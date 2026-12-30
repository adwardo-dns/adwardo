#!/usr/bin/env python3
"""Exercise the Home Assistant 2026.12.4 client on loopback. Install adguardhome==1.0.0."""

import argparse
import asyncio
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

from adguardhome import AdGuardHome, AdGuardHomeAuthenticationError, AdGuardHomeResponseError
from aiohttp import ClientSession

from history import configure
from manage import list_server
from server import ADDRESS, FIXTURE_AUTH, HOST, NXDOMAIN, check, request, running, verify


async def rejected(call, expected):
    try:
        await call
    except AdGuardHomeAuthenticationError:
        check(expected == 401, "unexpected authentication error")
    except AdGuardHomeResponseError as error:
        check(error.status == expected, f"expected HTTP {expected}, got {error.status}")
    else:
        raise AssertionError(f"expected HTTP {expected}, request succeeded")


def dns(server, name, blocked):
    query = request(name, 101)
    verify(server.exchange(query), query, () if blocked else (ADDRESS,), NXDOMAIN if blocked else 0)


async def core_poll(server, api):
    from homeassistant.components.adguard.coordinator import (
        AdGuardHomeStateCoordinator, AdGuardHomeStatisticsCoordinator, AdGuardHomeUpdateCoordinator)
    from homeassistant.components.adguard.sensor import SENSORS
    from homeassistant.components.adguard.services import SERVICE_URL_SCHEMA
    from homeassistant.config_entries import ConfigEntry, ConfigEntryState
    from homeassistant.core import HomeAssistant

    hass = HomeAssistant(str(server.path.parent))
    entry = ConfigEntry(domain="adguard", title="Test", version=1, minor_version=2, data={}, options=None,
                        source="user", unique_id=None, discovery_keys=MappingProxyType({}),
                        subentries_data=None, state=ConfigEntryState.SETUP_IN_PROGRESS)
    state = AdGuardHomeStateCoordinator(hass, entry, api)
    stats = AdGuardHomeStatisticsCoordinator(hass, entry, api)
    update = AdGuardHomeUpdateCoordinator(hass, entry, api)
    # Align their polls to exercise nine simultaneous requests through the bounded listener.
    await asyncio.gather(state.async_config_entry_first_refresh(), stats.async_config_entry_first_refresh(),
                         update.async_refresh())
    check(state.data.dhcp_enabled is None and state.data.status.protection_enabled, "wrong HA state")
    check(update.last_update_success and update.data.disabled, "HA updater active or failed")
    values = {sensor.key: sensor.value_fn(stats.data) for sensor in SENSORS}
    check(values["blocked_percentage"] == 50 and values["rules_count"] == 2, "wrong HA sensor values")
    alias = stats.data.blocklists[0].url
    check(SERVICE_URL_SCHEMA({"url": alias})["url"] == alias, "HA action changed the subscription alias")
    print("PASS concurrent Home Assistant Core state, statistics and update coordinators")


async def subscriptions(server, lists, allows):
    with list_server() as publisher:
        url = f"http://{HOST}:{publisher.server_port}/private-source"
        await lists.add(url, name="Test")
        dns(server, "subscribed.test", True)
        local, added = await lists.list()
        check(added.name == "Test" and added.rules_count == 1, "wrong subscription metadata")
        check(added.url != local.url and "/private-source" not in added.url and str(server.list) not in local.url,
              "private source revealed or duplicate alias")
        before = server.path.read_bytes()
        await rejected(lists.add(url, name="Duplicate"), 400)
        await rejected(lists.update(added.url, new_url=url), 400)
        check(server.path.read_bytes() == before, "invalid list action changed settings")
        await lists.disable(added.url)
        dns(server, "subscribed.test", False)
        await lists.enable(added.url)
        dns(server, "subscribed.test", True)
        allow_url = f"http://{HOST}:{publisher.server_port}/allow"
        await allows.add(allow_url, name="Exceptions")
        dns(server, "subscribed.test", False)
        publisher.hits.clear()
        publisher.rules["/private-source"] = b"||updated.test^\n"
        publisher.rules["/allow"] = b"@@||updated.test^\n"
        local_allow = server.list.with_name("allow.txt")
        local_allow.write_text("||other.test^\n")
        check(await lists.refresh() == 1 and await lists.refresh() == 0, "wrong refresh count")
        check(publisher.hits == ["/private-source"] * 2, "blocklist refresh downloaded exceptions")
        dns(server, "subscribed.test", False)
        dns(server, "updated.test", True)
        dns(server, "safe.test", False)
        check(await allows.refresh() == 2 and publisher.hits[-1:] == ["/allow"], "wrong allowlist refresh")
        dns(server, "updated.test", False)
        dns(server, "safe.test", True)
        local_allow.write_text("||safe.test^\n")
        await allows.remove(allow_url)
        dns(server, "updated.test", True)
        await lists.remove(added.url)
        dns(server, "updated.test", False)
        await lists.add(url, name="Test")
        await lists.remove(url)
        check(await lists.list() == (local,), "unrelated blocklist changed")
    print("PASS private aliases, blocklist add, disable, enable, refresh and removal")


async def exercise(server, session, core):
    url = "http://%s:%s" % server.web
    api = AdGuardHome(url, username="fixture", password="fixture-sample", session=session)
    anonymous = AdGuardHome(url, session=session)
    await rejected(api.status(), 404)
    await rejected(api.filtering.config(), 404)
    await rejected(api.disable_protection(), 404)
    await rejected(api.update.get(), 404)
    check(server.path.read_bytes() == server.original, "disabled API changed settings")
    server.config["http"]["agh_api"] = True
    server.reload()
    before = server.path.read_bytes()
    await rejected(anonymous.status(), 401)
    await rejected(anonymous.disable_protection(), 401)
    check((await api.status()).running, "setup failed")

    # The integration polls all six switches at once, then statistics and blocklists together.
    status, filtering, log, parental, browsing, search = await asyncio.gather(
        api.status(), api.filtering.config(), api.querylog.config(), api.parental.enabled(),
        api.safebrowsing.enabled(), api.safesearch.config())
    check(status.protection_enabled and status.protection_resumes_in is None, "wrong protection state")
    check(filtering.enabled and filtering.update_interval == timedelta(hours=12), "wrong filter settings")
    check(not log.enabled and log.retention == timedelta(seconds=73), "wrong query log settings")
    check(not any((status.dhcp_available, parental, browsing, search.enabled)), "unsupported switch on")
    dns(server, "blocked.test", True)
    dns(server, "safe.test", False)
    stats, lists = await asyncio.gather(api.stats.get(), api.filtering.blocklists.list())
    check(stats.dns_queries == 2 and stats.blocked_filtering == 1 and stats.blocked_percentage == 50,
          "wrong DNS sensors")
    check(not any((stats.blocked_parental, stats.blocked_safebrowsing, stats.enforced_safesearch)),
          "unsupported activity reported")
    check(sum(item.rules_count for item in lists) == 2, "wrong rules count")
    update = await api.update.get()
    check(update.disabled and not update.can_autoupdate and not update.new_version, "AGH updater advertised")
    if core:
        await core_poll(server, api)
    for action in (api.dhcp.config, api.blocked_services.get, api.parental.enable,
                   api.safebrowsing.enable, api.safesearch.enable, api.update.install):
        await rejected(action(), 404)
    await rejected(api.disable_protection(timedelta(minutes=1)), 400)
    await rejected(api.filtering.set_config(replace(filtering, update_interval=timedelta(days=1))), 400)
    await rejected(api.querylog.set_config(replace(log, anonymize_client_ip=True)), 400)
    await rejected(api.querylog.set_config(replace(log, retention=timedelta(hours=1))), 400)
    check(server.path.read_bytes() == before, "poll or rejected operation changed settings")
    print("PASS opt-in, authentication, concurrent polls, DNS sensors and unsupported operations")

    await api.disable_protection()
    check(not (await api.status()).protection_enabled, "protection still on")
    dns(server, "blocked.test", False)
    await api.enable_protection()
    dns(server, "blocked.test", True)
    await api.filtering.disable()
    check(not (await api.filtering.config()).enabled, "filtering still on")
    dns(server, "blocked.test", False)
    await api.filtering.enable()
    dns(server, "blocked.test", True)
    check(await api.filtering.config() == filtering, "filter interval changed")
    await api.querylog.enable()
    check(await api.querylog.config() == replace(log, enabled=True), "log retention changed")
    dns(server, "blocked.test", True)
    async with session.get(url + "/api/v1/queries", headers={"Authorization": FIXTURE_AUTH}) as response:
        page = await response.json()
    check(page["capacity"] == 1024 and page["queries"][0]["name"] == "blocked.test", "log not active")
    await api.querylog.disable()
    check(await api.querylog.config() == log, "query log settings changed")
    print("PASS protection, filtering, bounded RAM query log and preserved intervals")
    await subscriptions(server, api.filtering.blocklists, api.filtering.allowlists)
    check(server.source.read_bytes() == server.original, "edited original import")


async def run(binary, core):
    def setup(server):
        configure(server)
        server.config["history"] = dict(max_age_seconds=73)
        server.config["filtering"]["filters_update_interval"] = 12

    args = SimpleNamespace(bench=False, reference=False, binary=binary)
    with running(args, configure=setup, import_native=True) as server:
        async with ClientSession() as session:
            await exercise(server, session, core)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/adwardo"))
    parser.add_argument("--core", action="store_true", help="also run homeassistant==2026.12.4 coordinators")
    args = parser.parse_args()
    asyncio.run(run(args.binary, args.core))
