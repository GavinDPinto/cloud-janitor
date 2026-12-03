"""Bundled, approximate price table.

The numbers in ``data/prices.json`` are rough us-east-1 on-demand list prices,
scaled per region by a multiplier. They exist to rank findings and give a
ballpark monthly figure -- they are *not* a substitute for Cost Explorer.
"""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any

PRICING_DISCLAIMER = (
    "Costs are APPROXIMATE estimates from a bundled on-demand price table "
    "(us-east-1 list prices scaled per region). They ignore discounts, free tier, "
    "data transfer and taxes. Verify in AWS Cost Explorer before acting."
)


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


class PriceTable:
    def __init__(self, data: dict[str, Any]):
        self.data = data

    @classmethod
    def load(cls, override_path: str | Path | None = None) -> PriceTable:
        raw = resources.files("cloud_janitor").joinpath("data/prices.json").read_text()
        data = json.loads(raw)
        if override_path:
            data = _deep_merge(data, json.loads(Path(override_path).read_text()))
        return cls(data)

    # -- helpers -----------------------------------------------------------
    @property
    def hours(self) -> float:
        return float(self.data.get("hours_per_month", 730))

    def multiplier(self, region: str) -> float:
        return float(
            self.data.get("region_multipliers", {}).get(region, self.data.get("default_region_multiplier", 1.0))
        )

    def _hourly(self, rate: float, region: str) -> float:
        return rate * self.hours * self.multiplier(region)

    # -- per-resource estimates -------------------------------------------
    def ebs_volume(
        self,
        region: str,
        size_gb: int,
        volume_type: str = "gp2",
        iops: int | None = None,
    ) -> float:
        gb_rate = self.data["ebs_gb_month"].get(volume_type, self.data["ebs_gb_month"]["gp2"])
        cost = size_gb * gb_rate
        iops_rate = self.data.get("ebs_iops_month", {}).get(volume_type)
        if iops and iops_rate:
            billable = iops
            if volume_type == "gp3":
                billable = max(0, iops - int(self.data.get("gp3_included_iops", 3000)))
            cost += billable * iops_rate
        return cost * self.multiplier(region)

    def ebs_snapshot(self, region: str, size_gb: int) -> float:
        # Snapshots are incremental, so billing on full volume size is an upper bound.
        return size_gb * self.data["ebs_snapshot_gb_month"] * self.multiplier(region)

    def public_ipv4(self, region: str) -> float:
        return self._hourly(self.data["public_ipv4_hour"], region)

    def load_balancer(self, region: str, lb_type: str) -> float:
        rates = self.data["load_balancer_hour"]
        return self._hourly(rates.get(lb_type, rates["application"]), region)

    def nat_gateway(self, region: str) -> float:
        return self._hourly(self.data["nat_gateway_hour"], region)

    def s3_storage(self, region: str, size_bytes: float) -> float:
        return (size_bytes / 1024**3) * self.data["s3_standard_gb_month"] * self.multiplier(region)

    def rds_instance(
        self,
        region: str,
        instance_class: str,
        storage_gb: int,
        storage_type: str = "gp2",
        multi_az: bool = False,
    ) -> float:
        hourly = self.data["rds_instance_hour"].get(instance_class, self.data["rds_default_instance_hour"])
        storage_rates = self.data["rds_storage_gb_month"]
        storage = storage_gb * storage_rates.get(storage_type, storage_rates["gp2"])
        factor = 2 if multi_az else 1
        return (hourly * self.hours + storage) * factor * self.multiplier(region)
