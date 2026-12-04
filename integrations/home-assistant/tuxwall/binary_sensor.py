"""Binary sensors: per-core-service health plus an aggregate, Tripwire,
WAN / IPv6 connectivity and the device threat flag."""
from __future__ import annotations

from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
    BinarySensorEntityDescription,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import summary_data
from .const import ATTR_CHECKED_SERVICES, ATTR_DOWN_SERVICES, ATTR_HEALTH_PROBLEMS, CORE_SERVICES, DOMAIN
from .coordinator import TuxwallCoordinator
from .entity import TuxwallEntity, iso_attributes

FRIENDLY = {
    "unbound.service": "Unbound DNS",
    "kea-dhcp4-server.service": "Kea DHCP",
    "radvd.service": "radvd",
    "nginx.service": "nginx",
    "suricata.service": "Suricata IDS",
    "crowdsec.service": "CrowdSec",
    "crowdsec-firewall-bouncer.service": "CrowdSec Bouncer",
    "wg-quick@wg0.service": "WireGuard",
    "tuxwall.service": "tuxwall",
    "tuxwall-agent.service": "tuxwall-agent",
    "tuxwall-nat.service": "tuxwall-nat",
    "tuxwall-sqm.service": "tuxwall-sqm",
}

BINARY_SENSORS: tuple[BinarySensorEntityDescription, ...] = (
    BinarySensorEntityDescription(key="tripwire", translation_key="tripwire", has_entity_name=True,
                                  device_class=BinarySensorDeviceClass.PROBLEM),
    BinarySensorEntityDescription(key="wan_connectivity", translation_key="wan_connectivity",
                                  has_entity_name=True, device_class=BinarySensorDeviceClass.CONNECTIVITY),
    BinarySensorEntityDescription(key="ipv6_connectivity", translation_key="ipv6_connectivity",
                                  has_entity_name=True, device_class=BinarySensorDeviceClass.CONNECTIVITY),
    BinarySensorEntityDescription(key="device_threat", translation_key="device_threat", has_entity_name=True,
                                  device_class=BinarySensorDeviceClass.PROBLEM),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coordinator: TuxwallCoordinator = hass.data[DOMAIN][entry.entry_id]["coordinator"]
    entities: list[BinarySensorEntity] = [CoreServicesHealthy(coordinator, entry)]
    entities.extend(
        ServiceBinarySensor(coordinator, entry, row["unit"], row.get("label"))
        for row in summary_data.core_units(coordinator.data, CORE_SERVICES)
    )
    entities.extend(TuxwallBinarySensor(coordinator, entry, desc) for desc in BINARY_SENSORS)
    async_add_entities(entities)


def _services(coordinator: TuxwallCoordinator) -> list[dict[str, Any]]:
    return (coordinator.data or {}).get("services") or []


def _service(coordinator: TuxwallCoordinator, unit: str) -> dict[str, Any] | None:
    return next((s for s in _services(coordinator) if s.get("unit") == unit), None)


def _services_known(coordinator: TuxwallCoordinator) -> bool:
    return summary_data.section(coordinator.data, "services") is not None


class ServiceBinarySensor(TuxwallEntity, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.RUNNING

    def __init__(self, coordinator: TuxwallCoordinator, entry: ConfigEntry, unit: str,
                 label: str | None = None) -> None:
        super().__init__(coordinator, entry)
        self.unit = unit
        self._attr_name = f"TuxWall {FRIENDLY.get(unit) or label or unit}"
        self._attr_unique_id = f"{entry.entry_id}_svc_{unit.replace('@', '_')}"
        # 1.4.0: services beyond the original core set start disabled
        self._attr_entity_registry_enabled_default = summary_data.default_enabled(unit, CORE_SERVICES)

    @property
    def available(self) -> bool:
        return super().available and _service(self.coordinator, self.unit) is not None

    @property
    def is_on(self) -> bool:
        return summary_data.unit_running(_service(self.coordinator, self.unit))

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        svc = _service(self.coordinator, self.unit) or {}
        attrs = {"sub": svc.get("sub"), "description": svc.get("desc")}
        if "status" in svc:      # TuxWall 3.4.2+: running / degraded / stopped / failed
            attrs["status"] = svc.get("status")
        return attrs


class CoreServicesHealthy(TuxwallEntity, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.RUNNING
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: TuxwallCoordinator, entry: ConfigEntry) -> None:
        super().__init__(coordinator, entry)
        self._attr_name = "TuxWall core services healthy"
        self._attr_unique_id = f"{entry.entry_id}_core_healthy"

    def _down(self) -> list[str]:
        return summary_data.down_units(self.coordinator.data, CORE_SERVICES)

    def _health(self) -> list[dict[str, Any]]:
        return summary_data.health_problems(self.coordinator.data)

    @property
    def available(self) -> bool:
        return super().available and _services_known(self.coordinator)

    @property
    def is_on(self) -> bool:
        return not self._down() and not self._health()

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {ATTR_DOWN_SERVICES: self._down(),
                ATTR_HEALTH_PROBLEMS: [p.get("title") for p in self._health()],
                ATTR_CHECKED_SERVICES: len(summary_data.checked_units(self.coordinator.data, CORE_SERVICES))}


class TuxwallBinarySensor(TuxwallEntity, BinarySensorEntity):
    def __init__(
        self,
        coordinator: TuxwallCoordinator,
        entry: ConfigEntry,
        description: BinarySensorEntityDescription,
    ) -> None:
        super().__init__(coordinator, entry)
        self.entity_description = description
        self._attr_unique_id = f"{entry.entry_id}_{description.key}"

    @property
    def available(self) -> bool:
        return super().available and summary_data.available(
            self.coordinator.data, self.entity_description.key)

    @property
    def is_on(self) -> bool | None:
        value = summary_data.value(self.coordinator.data, self.entity_description.key)
        return None if value is None else bool(value)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return iso_attributes(summary_data.attributes(self.coordinator.data, self.entity_description.key))
