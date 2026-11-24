"""EcoFlow Power Kits Power Hub support."""

import asyncio
import collections
import re
import struct
import time
from collections.abc import Awaitable, Callable

from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData

from ..commands import TimeCommands
from ..connection import ConnectionState
from ..devicebase import DeviceBase
from ..entity import controls
from ..entity.base import dynamic
from ..exceptions import AuthErrors, CommandNotConfirmedError
from ..model import (
    PowerHubAcData,
    PowerHubBatteryData,
    PowerHubBmsData,
    PowerHubDc48vData,
    PowerHubDcInData,
    PowerHubDcOutData,
    PowerHubMpptData,
    PowerHubMpptPortData,
    PowerHubSystemData,
)
from ..packet import Packet
from ..props import Field, RawDataProps, field_group
from ..props.enums import IntFieldValue
from ..props.raw_data_field import dataclass_attr_mapper, raw_field
from ..props.transforms import pdiv

bms = dataclass_attr_mapper(PowerHubBmsData)
mppt = dataclass_attr_mapper(PowerHubMpptData)
dcin = dataclass_attr_mapper(PowerHubDcInData)
system = dataclass_attr_mapper(PowerHubSystemData)
mppt_ports = dataclass_attr_mapper(PowerHubMpptPortData)
ac = dataclass_attr_mapper(PowerHubAcData)
dc_out = dataclass_attr_mapper(PowerHubDcOutData)
millivolts_to_volts = pdiv(1000, 3)
tenths = pdiv(10, 1)
hundredths = pdiv(100, 2)


class AcPowerSupplyMode(IntFieldValue):
    """The app's "AC power supply mode": which source the AC output draws on first"""

    UNKNOWN = -1

    PRIORITIZE_GRID = 1
    PRIORITIZE_BATTERY = 2


# The hub acknowledges a command it took within about 2 s (5 s when the first Bluetooth
# write is rejected and retried), and reports the new state in its next status packet.
# Those only come every 1 to 2.5 s per module, with quiet spells of up to 13 s on the
# DC-output module, so the state is given a long time to show up. Seen: acknowledged
# 1.9 to 5.2 s after the send, state visible 0.6 to 3.4 s after that, and 12.8 s of
# silence from one module
_ACK_TIMEOUT = 5.0
_CONFIRM_TIMEOUT = 20.0
_CONFIRM_POLL = 0.25
_COMMAND_ATTEMPTS = 2
# The app leaves a few seconds between its once per session write to the DC-output module
# and any change to it, so wait for that write's reply before sending a change
_PRIME_SETTLE = 3.0

# The hub has nine battery slots, drawn in the app as three groups of three. A pack
# reports with `dsrc` 0xGS, where G is its group and S its place in the group (the app's
# "port G-S", which the module directory lists the same way), so the pack number is
# (G - 1) * 3 + S. The only pack seen was on port 3-3 (`dsrc` 0x33), which the app draws
# as the ninth slot. Packs reporting any other `dsrc` are numbered in the order they
# show up
_BATTERY_SLOTS = 9
_BATTERY_NOMINAL_VOLTAGE = 51.2

# Command ids of the battery module's limits: the discharge limit and the charge limit
_BMS_DISCHARGE_LIMIT = 0x33
_BMS_CHARGE_LIMIT = 0x31

# How long to wait for the module directory when setting up, in seconds
_MODULE_DETECT_TIMEOUT = 5.0

# Each 48 V output module (`0x12`) has two ports and sits in one of the hub's module slots
# (1 to 3). Its slot is its `dsrc`/`ddst` address and its last byte in the module
# directory. Each module sits on one of the hub's three battery buses (BATTERY 1 to 3) and its
# `dsrc` is the bus number, so its ports are named by bus and port: bus 2's second port is "2-2" (the app calls each module's two ports "01" and "02")
_DC_48V_SLOTS = 3

# The 48 V output module (`0x12`) takes one command per port and direction in its `0x15`
# write, sent as `ff <code> 00 00`. The four codes are the four 4-bit values with one bit
# clear (bit 0 port 01 off, bit 1 port 01 on, bit 2 port 02 off, bit 3 port 02 on, where
# port 01 and 02 are the app's names). Each was seen once, with the app switching port 01
# on, 02 on, 01 off and 02 off in turn. Sending the code for the target *state* instead
# (an earlier reading of the same four writes) hit the wrong port: the hub acknowledged
# it and nothing changed
_DC_48V_PORT_CODES = {
    (1, False): 0x0E,
    (1, True): 0x0D,
    (2, False): 0x0B,
    (2, True): 0x07,
}

# One module's entry in the hub's module directory (`0x35`/`0x11`): its serial number,
# then a type byte of 0x01, the module id 0x12, thirteen bytes, the module id again and
# the slot. Checked against two captures: slot 3 with one module, then slots 1 and 2
_DC_48V_DIRECTORY_ENTRY = re.compile(
    rb"[A-Z0-9]{16}\x01\x12.{13}\x12([\x01-\x09])", re.DOTALL
)

# The official app syncs the clock about a second after its login reply
_TIME_SYNC_DELAY = 1.5


def _ac_current_payload(
    charging: int | None = None, input_current: int | None = None
) -> bytes:
    """
    Payload of the `0x02/0x07` command that sets the AC charging and input currents

    Byte 3 is the charging current and byte 7 the input current limit, both in amps,
    where 0xFF leaves one unchanged. The app's dialog sends both together, but each can
    be sent alone. Byte 6 is 1 and byte 9 is 0 in every one of these the app sends
    """
    return bytes(
        [
            0xFF,
            0xFF,
            0xFF,
            0xFF if charging is None else charging,
            0xFF,
            0xFF,
            0x01,
            0xFF if input_current is None else input_current,
            0xFF,
            0x00,
        ]
    )


def _mppt_port_payload(index: int, enabled: bool) -> bytes:
    """Payload of the `0x05/0x06` command: byte `index` is 1 to turn that port on"""
    payload = bytearray(b"\xff" * 20)
    payload[index] = int(enabled)
    return bytes(payload)


def _rtc_payload() -> bytes:
    """UTC seconds + timezone as `<L time><b tz hours><b tz minutes>`"""
    tz_offset = (
        (time.timezone if (time.localtime().tm_isdst == 0) else time.altzone)
        / 60
        / 60
        * -1
    )
    tz_maj = int(tz_offset)
    tz_min = int((tz_offset - tz_maj) * 100)
    return struct.pack("<Lbb", int(time.time()), tz_maj, tz_min)


class Device(DeviceBase, RawDataProps):
    """Power Kits Power Hub"""

    SN_PREFIX = (b"M109",)
    NAME_PREFIX = "EF-M10"
    RECONNECT_IN_PLACE = True
    # The hub's write characteristic only supports "write" (not write-without-response)
    # and its replies to the md5-key auth never arrive: match what the official app does
    WRITE_WITH_RESPONSE = True
    LOGIN_WITH_USER_ID = True
    # The battery records come a moment after the login, so the setup flow waits for one
    # (up to the time `_track_battery_slots` allows) before it picks the extra batteries
    EXTRA_BATTERY_DETECT_TIMEOUT = 5.0
    # The packs report one after the other, up to a second apart (three packs were seen
    # 0.3 s apart), so the setup flow keeps listening a little after the first one
    EXTRA_BATTERY_SETTLE_TIME = 2.0

    battery_level = raw_field(bms.soc)
    battery_charge_limit_max = raw_field(bms.charge_limit_max)
    battery_charge_limit_min = raw_field(bms.discharge_limit_min)
    # The app's "Input" and "Output" add up the AC, solar and DC readings, see
    # `_update_power_totals`. The AC and DC output readings come from their own modules
    ac_input_power = raw_field(ac.input_power)
    ac_output_power = raw_field(ac.output_power)
    # The DC 12/24 output port's own readings (one port, set to 12 V or 24 V)
    dc_12_24_output_port_power = raw_field(dc_out.power)
    dc_12_24_output_port_voltage = raw_field(
        dc_out.measured_voltage, millivolts_to_volts
    )
    dc_12_24_output_port_current = raw_field(dc_out.measured_current, pdiv(1000, 3))
    input_power = Field[int]()
    output_power = Field[int]()

    battery_voltage = raw_field(mppt.battery_voltage, millivolts_to_volts)
    battery_current = raw_field(mppt.battery_current, pdiv(1000, 3))
    # The two MPPT inputs are DC input ports 2 and 3 (port 1 is the alternator input):
    # with solar on port 2 only, the record's first input carried the power
    dc_input_port_2_voltage = raw_field(mppt.pv_voltage_1, millivolts_to_volts)
    dc_input_port_2_current = raw_field(mppt.pv_current_1, pdiv(1000, 3))
    dc_input_port_2_power = raw_field(mppt.pv_power_1)
    dc_input_port_3_voltage = raw_field(mppt.pv_voltage_2, millivolts_to_volts)
    dc_input_port_3_current = raw_field(mppt.pv_current_2, pdiv(1000, 3))
    dc_input_port_3_power = raw_field(mppt.pv_power_2)
    dc_input_port_2_heatsink_temperature = raw_field(mppt.heatsink_temperature_1)
    dc_input_port_3_heatsink_temperature = raw_field(mppt.heatsink_temperature_2)
    pcb_temperature = raw_field(mppt.pcb_temperature)

    # Port switches, named like the other devices. The app calls DC input port 1 the
    # "alternator" and ports 2 and 3 "solar 01" and "solar 02". AC battery charging is
    # the app's "AC charging" switch, which allows charging the batteries from AC.
    # DC input port 1 and AC battery charging are backed by "disabled" flags (0 means
    # on), ports 2 and 3 by "enabled" flags (1 means on)
    dc_input_port_1_voltage = raw_field(dcin.voltage, millivolts_to_volts)
    dc_input_port_1_current = raw_field(dcin.current, pdiv(1000, 3))
    dc_input_port_1_power = raw_field(dcin.power)
    low_consumption_mode = raw_field(system.low_consumption, lambda x: x == 1)
    dc_input_port = raw_field(dcin.port_disabled, lambda x: x == 0)
    dc_input_port_2 = raw_field(mppt_ports.port_2_enabled, lambda x: x == 1)
    dc_input_port_3 = raw_field(mppt_ports.port_3_enabled, lambda x: x == 1)
    # The AC input voltage drops to 0 within a second of unplugging, with or without
    # AC charging on (seen at 464 W and idle), and reads the grid's voltage otherwise,
    # so anything above a few volts means the input is live. The reading comes from the
    # AC module's record, which only arrives while the module is awake
    plugged_in_ac = raw_field(ac.input_voltage, lambda mv: mv > 20_000)
    ac_battery_charging = raw_field(ac.battery_charging_disabled, lambda x: x == 0)
    # The AC output is on while it has a voltage, and the DC marker reads 0 while it is on
    ac_output_port = raw_field(ac.output_voltage, lambda x: x > 0)
    # Read-only settings the app shows per alternator port (diagnostic sensors)
    dc_input_port_minimum_voltage = raw_field(dcin.minimum_voltage, tenths)
    dc_input_port_2_minimum_voltage = raw_field(
        mppt_ports.port_2_minimum_voltage, tenths
    )
    dc_input_port_3_minimum_voltage = raw_field(
        mppt_ports.port_3_minimum_voltage, tenths
    )
    dc_input_port_cable_length = raw_field(dcin.cable_length, hundredths)
    dc_input_port_2_cable_length = raw_field(mppt_ports.port_2_cable_length, hundredths)
    dc_input_port_3_cable_length = raw_field(mppt_ports.port_3_cable_length, hundredths)
    # Read-only settings of the AC and DC outputs the app shows (diagnostic sensors)
    ac_power_supply_mode = raw_field(ac.power_supply_mode, AcPowerSupplyMode.from_value)
    # The 48 V output ports, two per module, numbered by module slot (see
    # `_DC_48V_SLOTS`). Only the ports of modules the hub lists get an entity
    dc_48v_output_port_1_1 = Field[bool]()
    dc_48v_output_port_1_2 = Field[bool]()
    dc_48v_output_port_2_1 = Field[bool]()
    dc_48v_output_port_2_2 = Field[bool]()
    dc_48v_output_port_3_1 = Field[bool]()
    dc_48v_output_port_3_2 = Field[bool]()
    # Readings of the first port of each module (the app's "01")
    dc_48v_output_port_1_1_power = Field[int]()
    dc_48v_output_port_1_1_current = Field[float]()
    dc_48v_output_port_2_1_power = Field[int]()
    dc_48v_output_port_2_1_current = Field[float]()
    dc_48v_output_port_3_1_power = Field[int]()
    dc_48v_output_port_3_1_current = Field[float]()
    ac_charging_current = raw_field(ac.ac_charging_current)
    ac_input_current = raw_field(ac.ac_input_current)
    dc_output_port = Field[bool]()

    # One group of fields per battery pack, named so that the extra-battery sub-devices
    # (see `device_mappings.extra_battery_indices`) pick them up
    battery_enabled = field_group(
        lambda _: Field[bool](), _BATTERY_SLOTS, name_template="battery_{n}_enabled"
    )
    battery_sn = field_group(
        lambda _: Field[str](), _BATTERY_SLOTS, name_template="battery_{n}_sn"
    )
    battery_battery_level = field_group(
        lambda _: Field[int](),
        _BATTERY_SLOTS,
        name_template="battery_{n}_battery_level",
    )
    battery_capacity = field_group(
        lambda _: Field[int](), _BATTERY_SLOTS, name_template="battery_{n}_capacity"
    )
    battery_cell_temperature = field_group(
        lambda _: Field[int](),
        _BATTERY_SLOTS,
        name_template="battery_{n}_cell_temperature",
    )
    pack_voltage = field_group(
        lambda _: Field[float](), _BATTERY_SLOTS, name_template="battery_{n}_voltage"
    )
    pack_current = field_group(
        lambda _: Field[float](), _BATTERY_SLOTS, name_template="battery_{n}_current"
    )
    battery_max_cell_voltage = field_group(
        lambda _: Field[float](),
        _BATTERY_SLOTS,
        name_template="battery_{n}_max_cell_voltage",
    )
    battery_min_cell_voltage = field_group(
        lambda _: Field[float](),
        _BATTERY_SLOTS,
        name_template="battery_{n}_min_cell_voltage",
    )
    battery_input_power = field_group(
        lambda _: Field[int](), _BATTERY_SLOTS, name_template="battery_{n}_input_power"
    )
    battery_output_power = field_group(
        lambda _: Field[int](), _BATTERY_SLOTS, name_template="battery_{n}_output_power"
    )
    battery_cycles = field_group(
        lambda _: Field[int](), _BATTERY_SLOTS, name_template="battery_{n}_cycles"
    )
    battery_mos_temperature = field_group(
        lambda _: Field[int](),
        _BATTERY_SLOTS,
        name_template="battery_{n}_mos_temperature",
    )
    # Minutes of battery left at the current net discharge, from the aggregate battery
    # record; left out while charging (`charge_state` 2), when the field isn't a runtime
    battery_time_remaining = Field[int]()
    battery_time_to_full = field_group(
        lambda _: Field[int](), _BATTERY_SLOTS, name_template="battery_{n}_time_to_full"
    )

    def __init__(
        self, ble_dev: BLEDevice, adv_data: AdvertisementData, sn: str
    ) -> None:
        super().__init__(ble_dev, adv_data, sn)
        self._time_commands = TimeCommands(self)
        self._seen_battery_slots: set[int] = set()
        self._battery_slots_by_sn: dict[str, int] = {}
        self.on_connection_state_change(self._track_battery_slots)
        self.on_connection_state_change(self._schedule_time_sync)
        self._command_lock = asyncio.Lock()
        # Acknowledgements the hub has sent to settings, by (module, command id)
        self._acks: collections.Counter[tuple[int, int]] = collections.Counter()
        self._dc_module_primed = False
        self._dc_48v_primed: set[int] = set()
        self._dc_48v_slots: set[int] = set()
        self._dc_48v_directory_seen = False

    def _schedule_time_sync(self, state: ConnectionState) -> None:
        if state is ConnectionState.AUTHENTICATED:
            self._dc_module_primed = False
            self._dc_48v_primed.clear()
            self.call_later(
                _TIME_SYNC_DELAY, self._start_time_sync, key="power_hub_time_sync"
            )

    def _start_time_sync(self) -> None:
        if self._conn is not None:
            self._conn._add_task(self._send_time_sync())

    async def _send_time_sync(self) -> None:
        """Clock sync as the official app sends it right after logging in"""
        now = struct.pack("<L", int(time.time()))
        await self.send_packet(Packet(0x21, 0x35, 0x35, 0x11, b"\x01" + now))
        await self.send_packet(
            Packet(
                0x21,
                0x51,
                0x01,
                Packet.NET_BLE_COMMAND_CMD_CHECK_RET_TIME,
                _rtc_payload(),
            )
        )

    def _on_login_reply(self, payload: bytes) -> None:
        if (error := AuthErrors.from_payload(payload)) is None:
            self._logger.debug("Power Hub accepted the login")
            return
        self._logger.warning(
            "Power Hub rejected the login (%s, payload %s)",
            error.__name__,
            payload.hex(),
        )

    async def _send_setting(
        self,
        module: int,
        cmd_id: int,
        payload: bytes,
        *,
        cmd_set: int | None = None,
        follow_up: bool = True,
        ddst: int = 1,
    ) -> None:
        """
        Write a setting the way the official app does

        Settings go to a module, with its id as the command set unless `cmd_set` says
        otherwise (the DC-output module `0x51` uses `0x50`), where 0xFF leaves a field
        unchanged. The app follows changes to the input settings (DC input ports, AC
        battery charging) with a one byte `0x03/0x51` packet, but not output on/off
        switches, so `follow_up` is turned off for those
        """
        await self.send_packet(
            Packet(
                0x21,
                module,
                module if cmd_set is None else cmd_set,
                cmd_id,
                payload,
                ddst=ddst,
            ),
            raise_on_failure=True,
        )
        if follow_up:
            await self.send_packet(
                Packet(0x21, 0x00, 0x03, 0x51, b"\x01"), raise_on_failure=True
            )

    @staticmethod
    async def _wait_until(condition: Callable[[], bool], timeout: float) -> bool:
        """Poll `condition` until it holds, or give up after `timeout` seconds"""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while not condition():
            remaining = deadline - loop.time()
            if remaining <= 0:
                return False
            await asyncio.sleep(min(_CONFIRM_POLL, remaining))
        return True

    async def _apply_setting(
        self,
        label: str,
        module: int,
        cmd_id: int,
        payload: bytes,
        confirm: Callable[[], bool],
        *,
        cmd_set: int | None = None,
        follow_up: bool = True,
        prelude: Callable[[], Awaitable[None]] | None = None,
        ddst: int = 1,
        companion: tuple[int, bytes] | None = None,
        ack_cmd_id: int | None = None,
    ) -> None:
        """
        Send a setting and check that the hub reports it

        The hub can ignore a command without any error. It acknowledges the ones it
        takes, but those acknowledgements go missing sometimes, so the state it reports
        back is what counts. A command that isn't acknowledged within `_ACK_TIMEOUT` is
        sent once more. One that was acknowledged is given `_CONFIRM_TIMEOUT` to show up
        in the reported state, since the hub can be silent for a long while, and then
        `CommandNotConfirmedError` is raised. Commands run one at a time, so a second
        one can't be mistaken for a failure of the first

        `companion` is a second command (id and payload) of the same module sent right
        after the first, as the app does for settings that travel in pairs. The
        acknowledgement waited for is the one for `ack_cmd_id`, by default `cmd_id`
        """
        ack_key = (module, cmd_id if ack_cmd_id is None else ack_cmd_id)
        loop = asyncio.get_running_loop()
        async with self._command_lock:
            if prelude is not None:
                await prelude()
            for attempt in range(1, _COMMAND_ATTEMPTS + 1):
                acks_before = self._acks[ack_key]
                await self._send_setting(
                    module,
                    cmd_id,
                    payload,
                    cmd_set=cmd_set,
                    follow_up=follow_up and companion is None,
                    ddst=ddst,
                )
                if companion is not None:
                    await self._send_setting(
                        module,
                        companion[0],
                        companion[1],
                        cmd_set=cmd_set,
                        follow_up=follow_up,
                        ddst=ddst,
                    )
                sent = loop.time()
                while not confirm():
                    now = loop.time()
                    acknowledged = self._acks[ack_key] > acks_before
                    if now - sent >= _CONFIRM_TIMEOUT:
                        break
                    if not acknowledged and now - sent >= _ACK_TIMEOUT:
                        break
                    await asyncio.sleep(_CONFIRM_POLL)
                else:
                    return

                if self._acks[ack_key] > acks_before:
                    # The hub took it and still didn't report it: sending it again
                    # won't change that
                    raise CommandNotConfirmedError(
                        f"{label}: the Power Hub acknowledged the command but did not "
                        f"report the change within {_CONFIRM_TIMEOUT:.0f} s"
                    )
                if attempt < _COMMAND_ATTEMPTS:
                    self._logger.warning(
                        "%s: no acknowledgement from the Power Hub after %.0f s, "
                        "sending it again",
                        label,
                        _ACK_TIMEOUT,
                    )
        raise CommandNotConfirmedError(
            f"{label}: the Power Hub did not acknowledge the command after "
            f"{_COMMAND_ATTEMPTS} attempts"
        )

    async def _prime_dc_module(self) -> None:
        """
        Send the DC-output module (`0x51`) the write the app sends once per session

        The app sends `byte 5 = 1` a few seconds after connecting and before any change
        to this module's settings, and it is unknown what it sets. Do the same, but only
        for people who change one of them. The hub replies to it like it does to any
        setting, so wait for that reply, which also keeps it from being taken for the
        reply to the change that follows
        """
        if self._dc_module_primed:
            return
        acks_before = self._acks[(0x51, 0x22)]
        await self._send_setting(
            0x51,
            0x22,
            b"\xff" * 5 + b"\x01" + b"\xff" * 6,
            cmd_set=0x50,
            follow_up=False,
        )
        await self._wait_until(
            lambda: self._acks[(0x51, 0x22)] > acks_before, _PRIME_SETTLE
        )
        self._dc_module_primed = True

    @controls.switch(dc_input_port)
    async def enable_dc_input_port(self, enabled: bool):
        # Byte 4 is the "disabled" flag: 0 turns the input on, 1 turns it off
        payload = b"\xff" * 4 + bytes([int(not enabled)]) + b"\xff" * 10
        await self._apply_setting(
            "DC Input Port",
            0x50,
            0x21,
            payload,
            lambda: self.dc_input_port == enabled,
        )

    @controls.switch(dc_input_port_2)
    async def enable_dc_input_port_2(self, enabled: bool):
        await self._apply_setting(
            "DC Input Port (2)",
            0x05,
            0x06,
            _mppt_port_payload(0, enabled),
            lambda: self.dc_input_port_2 == enabled,
        )

    @controls.switch(dc_input_port_3)
    async def enable_dc_input_port_3(self, enabled: bool):
        await self._apply_setting(
            "DC Input Port (3)",
            0x05,
            0x06,
            _mppt_port_payload(1, enabled),
            lambda: self.dc_input_port_3 == enabled,
        )

    @controls.switch(ac_battery_charging)
    async def enable_ac_battery_charging(self, enabled: bool):
        # The app also fills byte 6 with 1 and byte 9 with 0 every time. What they set
        # is unknown, so they are sent exactly as the app sends them
        payload = (
            b"\xff" * 4
            + bytes([int(not enabled)])
            + bytes([0xFF, 0x01, 0xFF, 0xFF, 0x00])
        )
        await self._apply_setting(
            "AC Battery Charging",
            0x02,
            0x07,
            payload,
            lambda: self.ac_battery_charging == enabled,
        )

    @controls.switch(ac_output_port)
    async def enable_ac_output_port(self, enabled: bool):
        # Byte 0 is an "on" flag, byte 9 is 0 in every command the app sends
        payload = bytes([int(enabled)]) + b"\xff" * 8 + b"\x00"
        await self._apply_setting(
            "AC Output Port",
            0x02,
            0x07,
            payload,
            lambda: self.ac_output_port == enabled,
            follow_up=False,
        )

    @controls.current(ac_input_current, min=1, max=30, step=1)
    async def set_ac_input_current(self, value: float) -> bool:
        amps = int(value)
        # The app lowers the charging current itself when the new input limit would sit
        # below it, and sends it along. Do the same, but never touch it otherwise. Like
        # the output ports, no `0x03/0x51` packet follows
        charging = self.ac_charging_current
        lowered = amps if charging is not None and charging > amps else None
        # The hub reports 1 A back as 2 A (its effective minimum), so accept that too
        await self._apply_setting(
            "AC Input Current",
            0x02,
            0x07,
            _ac_current_payload(lowered, amps),
            lambda: self.ac_input_current in (amps, max(amps, 2)),
            follow_up=False,
        )
        return True

    @controls.current(
        ac_charging_current,
        min=1,
        max=dynamic(ac_input_current),
        step=1,
    )
    async def set_ac_charging_current(self, value: float) -> bool:
        amps = int(value)
        await self._apply_setting(
            "AC Charging Current",
            0x02,
            0x07,
            _ac_current_payload(charging=amps),
            lambda: self.ac_charging_current == amps,
            follow_up=False,
        )
        return True

    async def _set_battery_charge_limits(
        self, label: str, changed: str, minimum: int, maximum: int
    ) -> bool:
        """
        Write the discharge and charge limits the way the app does

        Both limits go to the battery module (`0x03`, command set `0x20`) in one go, the
        discharge limit (id `0x33`) and then the charge limit (id `0x31`), each a single
        byte holding the percentage, and the app sends the unchanged one along. That's
        done here too, and the change is only accepted once the hub reports it
        """
        if minimum > maximum:
            return False
        if changed == "min":
            ack = _BMS_DISCHARGE_LIMIT

            def confirm() -> bool:
                return self.battery_charge_limit_min == minimum

        else:
            ack = _BMS_CHARGE_LIMIT

            def confirm() -> bool:
                return self.battery_charge_limit_max == maximum

        await self._apply_setting(
            label,
            0x03,
            _BMS_DISCHARGE_LIMIT,
            bytes([minimum]),
            confirm,
            cmd_set=0x20,
            follow_up=False,
            ddst=0,
            companion=(_BMS_CHARGE_LIMIT, bytes([maximum])),
            ack_cmd_id=ack,
        )
        return True

    @controls.battery(battery_charge_limit_min, max=dynamic(battery_charge_limit_max))
    async def set_battery_charge_limit_min(self, limit: float) -> bool:
        maximum = self.battery_charge_limit_max
        if maximum is None:
            return False
        return await self._set_battery_charge_limits(
            "Battery Discharge Limit", "min", int(limit), maximum
        )

    @controls.battery(battery_charge_limit_max, min=dynamic(battery_charge_limit_min))
    async def set_battery_charge_limit_max(self, limit: float) -> bool:
        minimum = self.battery_charge_limit_min
        if minimum is None:
            return False
        return await self._set_battery_charge_limits(
            "Battery Charge Limit", "max", minimum, int(limit)
        )

    async def _prime_dc_48v_module(self, slot: int) -> None:
        """
        Ask a 48 V output module (`0x12`) for its ports, as the app does when it opens
        its output page and before it changes a port, and wait for the reply
        """
        if slot in self._dc_48v_primed:
            return
        acks_before = self._acks[(0x12, 0xA3)]
        await self.send_packet(
            Packet(0x21, 0x12, 0x12, 0x33, b"", ddst=slot), raise_on_failure=True
        )
        await self._wait_until(
            lambda: self._acks[(0x12, 0xA3)] > acks_before, _PRIME_SETTLE
        )
        self._dc_48v_primed.add(slot)

    async def _set_dc_48v_port(self, slot: int, place: int, enabled: bool) -> None:
        await self._apply_setting(
            f"DC 48V Output Port ({slot}-{place})",
            0x12,
            0x15,
            b"\xff" + bytes([_DC_48V_PORT_CODES[(place, enabled)]]) + b"\x00\x00",
            lambda: getattr(self, f"dc_48v_output_port_{slot}_{place}") == enabled,
            cmd_set=0x12,
            follow_up=False,
            ddst=slot,
            prelude=lambda: self._prime_dc_48v_module(slot),
        )

    @controls.switch(dc_48v_output_port_1_1)
    async def enable_dc_48v_output_port_1_1(self, enabled: bool):
        await self._set_dc_48v_port(1, 1, enabled)

    @controls.switch(dc_48v_output_port_1_2)
    async def enable_dc_48v_output_port_1_2(self, enabled: bool):
        await self._set_dc_48v_port(1, 2, enabled)

    @controls.switch(dc_48v_output_port_2_1)
    async def enable_dc_48v_output_port_2_1(self, enabled: bool):
        await self._set_dc_48v_port(2, 1, enabled)

    @controls.switch(dc_48v_output_port_2_2)
    async def enable_dc_48v_output_port_2_2(self, enabled: bool):
        await self._set_dc_48v_port(2, 2, enabled)

    @controls.switch(dc_48v_output_port_3_1)
    async def enable_dc_48v_output_port_3_1(self, enabled: bool):
        await self._set_dc_48v_port(3, 1, enabled)

    @controls.switch(dc_48v_output_port_3_2)
    async def enable_dc_48v_output_port_3_2(self, enabled: bool):
        await self._set_dc_48v_port(3, 2, enabled)

    def absent_entity_keys(self) -> set[str]:
        """
        Entities to leave out: the 48 V ports of module slots the hub did not list when
        it connected (see `wait_for_initialization`)
        """
        absent = {
            f"dc_48v_output_port_{slot}_{place}"
            for slot in range(1, _DC_48V_SLOTS + 1)
            if slot not in self._dc_48v_slots
            for place in (1, 2)
        }
        absent |= {
            f"dc_48v_output_port_{slot}_1_{reading}"
            for slot in range(1, _DC_48V_SLOTS + 1)
            if slot not in self._dc_48v_slots
            for reading in ("power", "current")
        }
        return absent

    async def wait_for_initialization(self) -> None:
        """
        Wait for the hub to list its 48 V output modules

        The hub sends its module directory as soon as it connects. Failing that, each
        module's first status record shows its slot, and those come every 2.4 s, so wait
        a little over one period after the first
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _MODULE_DETECT_TIMEOUT
        first_status: float | None = None
        while loop.time() < deadline and not self._dc_48v_directory_seen:
            if first_status is None and self._dc_48v_slots:
                first_status = loop.time()
            if first_status is not None and loop.time() - first_status > 2.6:
                break
            await asyncio.sleep(0.1)

    def _update_dc_48v_ports(self, slot: int, payload: bytes) -> None:
        if not 1 <= slot <= _DC_48V_SLOTS:
            return
        self._dc_48v_slots.add(slot)
        data = PowerHubDc48vData.from_bytes(payload)
        if (states := data.port_states) is None:
            return
        for place in range(2):
            self.set_value(
                f"dc_48v_output_port_{slot}_{place + 1}", bool(states >> place & 1)
            )
        self.set_value(f"dc_48v_output_port_{slot}_1_power", data.port_1_power)
        self.set_value(
            f"dc_48v_output_port_{slot}_1_current", data.port_1_current / 1000
        )
        self._update_power_totals()

    def _read_module_directory(self, payload: bytes) -> None:
        slots = {
            int.from_bytes(m.group(1))
            for m in _DC_48V_DIRECTORY_ENTRY.finditer(payload)
        }
        slots = {s for s in slots if 1 <= s <= _DC_48V_SLOTS}
        self._dc_48v_slots |= slots
        # A directory that lists no module this driver recognizes isn't the last word:
        # the modules' own status records still show their slots
        self._dc_48v_directory_seen = self._dc_48v_directory_seen or bool(slots)

    @controls.switch(dc_output_port)
    async def enable_dc_output_port(self, enabled: bool):
        await self._apply_setting(
            "DC Output Port",
            0x51,
            0x22,
            b"\xff" + bytes([int(enabled)]) + b"\xff" * 10,
            lambda: self.dc_output_port == enabled,
            cmd_set=0x50,
            follow_up=False,
            prelude=self._prime_dc_module,
        )

    def _track_battery_slots(self, state: ConnectionState) -> None:
        if state is not ConnectionState.AUTHENTICATED:
            return
        self._seen_battery_slots.clear()
        self.call_later(5, self._expire_missing_batteries, key="power_hub_batteries")

    def _expire_missing_batteries(self) -> None:
        for index in range(1, _BATTERY_SLOTS + 1):
            if index in self._seen_battery_slots:
                continue
            self.set_value(Device.battery_enabled[index], False)
            for field in (
                Device.battery_battery_level[index],
                Device.battery_cell_temperature[index],
                Device.battery_capacity[index],
            ):
                self.set_value(field, None)
        self._notify_updated()

    @staticmethod
    def battery_label(index: int) -> str:
        """Name of a battery by hub bus and slot on the bus: pack 6 is bus 2, slot 3"""
        return f"({(index - 1) // 3 + 1}-{(index - 1) % 3 + 1})"

    def _battery_slot(self, dsrc: int, sn: str) -> int | None:
        """The pack number (1 to 9) of the battery that sent a record, if there is room"""
        group, place = dsrc >> 4, dsrc & 0x0F
        if 1 <= group <= 3 and 1 <= place <= 3:
            return (group - 1) * 3 + place
        if sn in self._battery_slots_by_sn:
            return self._battery_slots_by_sn[sn]
        taken = set(self._battery_slots_by_sn.values())
        for slot in range(1, _BATTERY_SLOTS + 1):
            if slot not in taken:
                self._battery_slots_by_sn[sn] = slot
                return slot
        return None

    def _update_power_totals(self) -> None:
        """
        Add up the figures the app shows as "Input" and "Output"

        Input is the AC input plus the three DC inputs, output the AC output plus the DC
        outputs (the 12/24 V port and the 48 V ports). Checked on a hub with AC input and
        DC output only, and with a load on 48 V port 1 (the app's total and DC output
        both read the port's 27 W)
        """
        for total, parts in (
            (
                Device.input_power,
                (
                    self.ac_input_power,
                    self.dc_input_port_1_power,
                    self.dc_input_port_2_power,
                    self.dc_input_port_3_power,
                ),
            ),
            (
                Device.output_power,
                (
                    self.ac_output_power,
                    self.dc_12_24_output_port_power,
                    self.dc_48v_output_port_1_1_power,
                    self.dc_48v_output_port_2_1_power,
                    self.dc_48v_output_port_3_1_power,
                ),
            ),
        ):
            known = [part for part in parts if part is not None]
            if known:
                self.set_value(total, sum(known))

    @classmethod
    def check(cls, sn: bytes) -> bool:
        return sn[:4] in cls.SN_PREFIX

    async def packet_parse(self, data: bytes) -> Packet:
        # Power Hub uses the v3/0x13 payload XOR convention.
        return Packet.from_bytes(data, xor_payload=True)

    async def data_parse(self, packet: Packet) -> bool:
        self.reset_updated()

        match packet.src, packet.cmd_set, packet.cmd_id:
            case (0x03, 0x03, 0x1A):
                battery = self.update_from_bytes(PowerHubBatteryData, packet.payload)
                sn = battery.sn.rstrip(b"\x00").decode("ASCII", errors="replace")
                if (slot := self._battery_slot(packet.dsrc, sn)) is not None:
                    self._update_battery(slot, sn, battery)
            case (0x03, 0x03, 0x1C):
                bms_data = self.update_from_bytes(PowerHubBmsData, packet.payload)
                self.set_value(
                    Device.battery_time_remaining,
                    None if bms_data.charge_state == 2 else bms_data.remaining_time,
                )
            case (0x02, 0x02, 0x04):
                self.update_from_bytes(PowerHubSystemData, packet.payload)
            case (0x05, 0x05, 0x20):
                self.update_from_bytes(PowerHubMpptData, packet.payload)
                self.update_from_bytes(PowerHubMpptPortData, packet.payload)
                self._update_power_totals()
            case (0x04, 0x04, 0x06):
                self.update_from_bytes(PowerHubAcData, packet.payload)
                self._update_power_totals()
            case (0x51, 0x51, 0x20):
                dc_data = self.update_from_bytes(PowerHubDcOutData, packet.payload)
                self.set_value(
                    Device.dc_output_port,
                    dc_data.output_enabled == 1 or dc_data.output_marker == 0,
                )
                self._update_power_totals()
            case (0x50, 0x50, 0x20):
                self.update_from_bytes(PowerHubDcInData, packet.payload)
            case (0x12, 0x12, 0x0A):
                self._update_dc_48v_ports(packet.dsrc, packet.payload)
            case (0x35, 0x35, 0x11):
                self._read_module_directory(packet.payload)
                return True
            case (
                (0x50, 0x50, 0x21)
                | (0x05, 0x05, 0x06)
                | (0x02, 0x02, 0x07)
                | (0x51, 0x50, 0x22)
                | (0x12, 0x12, 0x15)
                | (0x12, 0x12, 0xA3)
                | (0x03, 0x20, 0x33)
                | (0x03, 0x20, 0x31)
            ):
                # Set-config acknowledgement, a one byte status where 0 is success. The
                # app sees these go missing for some writes that still take effect, so
                # a missing one is not treated as a failure
                self._acks[(packet.src, packet.cmd_id)] += 1
                self._logger.debug(
                    "Setting 0x%02X/0x%02X acknowledged: %s",
                    packet.src,
                    packet.cmd_id,
                    packet.payload.hex(),
                )
                return True
            case (0x35, 0x35, 0x36):
                self._on_login_reply(packet.payload)
                return True
            case (
                0x35,
                0x01,
                Packet.NET_BLE_COMMAND_CMD_SET_RET_TIME,
            ):
                if not packet.payload:
                    self._time_commands.async_send_all()
                return True
            case _:
                return False

        self._notify_updated()
        return True

    def _update_battery(self, index: int, sn: str, data: PowerHubBatteryData) -> None:
        self._seen_battery_slots.add(index)
        self.set_value(Device.battery_enabled[index], True)
        self.set_value(Device.battery_sn[index], sn)
        self.set_value(Device.battery_battery_level[index], data.soc)
        # Full capacity in Wh from the pack's mAh and its nominal voltage (a 16 cell LFP
        # pack: 80 Ah is the 4.10 kWh the app shows)
        self.set_value(
            Device.battery_capacity[index],
            round(data.full_capacity * _BATTERY_NOMINAL_VOLTAGE / 1000),
        )
        # The readings below were matched on a real hub while charging: `voltage` (mV) and
        # `current` (mA, positive while charging) multiply to the pack's own `input_power`
        # (4237 mA at 52.70 V is 223 W). `cycle_count`, the MOS temperatures and the cell
        # voltages are decoded but not yet checked against anything the app shows
        self.set_value(Device.pack_voltage[index], data.voltage / 1000)
        self.set_value(Device.pack_current[index], data.current / 1000)
        self.set_value(
            Device.battery_max_cell_voltage[index], data.max_cell_voltage / 1000
        )
        self.set_value(
            Device.battery_min_cell_voltage[index], data.min_cell_voltage / 1000
        )
        self.set_value(Device.battery_input_power[index], data.input_power)
        self.set_value(Device.battery_output_power[index], data.output_power)
        self.set_value(Device.battery_cycles[index], data.cycle_count)
        self.set_value(
            Device.battery_mos_temperature[index],
            max(data.mos_temperature_1, data.mos_temperature_2),
        )
        # Minutes until full, only while charging (`charge_state` 2). The pack reports a
        # placeholder of 5939 (99 h) when idle and 5939 or 7022 for the first seconds of
        # a charge, so anything over 5000 minutes is left out
        self.set_value(
            Device.battery_time_to_full[index],
            data.remaining_time
            if data.charge_state == 2 and data.remaining_time <= 5000
            else None,
        )
        # The pack reports its hottest and coolest cell: show their mean
        self.set_value(
            Device.battery_cell_temperature[index],
            round((data.max_cell_temperature + data.min_cell_temperature) / 2),
        )
