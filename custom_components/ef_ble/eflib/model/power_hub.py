from typing import Annotated

from .base import RawData


class PowerHubSystemData(RawData):
    """
    Power Hub system record (`src 0x02`, cmd set `0x02`, id `0x04`)

    `low_consumption` is 1 while the hub is in the app's "low-consumption mode", where
    AC input is turned off until AC charging or AC output is switched on. While it is 1
    the AC module sleeps and its record (`src 0x04`) arrives only in 30 s windows every
    5 min 30 s, with the byte reading 0 for those windows. Seen over 40 minutes of
    captures: it read 1 for the whole of one capture with no AC records, followed that
    window pattern in two others, and went to 0 for good when the hub left the mode and
    AC charging began. It read 0 throughout a capture where the AC record streamed.
    """

    reserved_0: Annotated[bytes, "58s"]
    low_consumption: Annotated[int, "B"]


class PowerHubBmsData(RawData):
    """
    Aggregate Power Hub battery record (`src 0x03`, cmd set `0x03`, id `0x1C`), the web
    API's "bmsTotal"

    `soc` matches the app's battery percentage. `charge_limit_max` and
    `discharge_limit_min` are the app's "Charge limit" and "Discharge limit" (in percent),
    which follow a change about half a second after the hub acknowledges it (checked over
    four changes: 0/50, 30/50, 30/70, 30/50 and 10/50). They are bmsChgUpline and
    bmsDsgDownline on the web API, whose ranges are 0 to 100 and 0 to 30.

    The fields below were matched against the web API's names (from the ioBroker
    ecoflow-mqtt adapter's power kit definitions) and a charge with AC input. The driver
    doesn't use them yet:

    - `charge_state` is totalChgDsgState: 0 idle, 1 discharging, 2 charging
    - `total_input_power` (W) is totalInWatts: 297, 405, 509 and 771 W while the first
      pack's own input power read the same. `total_output_power` is the next field, totalOutWatts
      by position; it read 0 and was never seen otherwise
    - `total_current` (0.1 A) is totalAmp: 145 for the 14.5 A the pack reported
    - `generator_start_soc` and `generator_stop_soc` read 20 and 80, in the ranges of
      oilStartDownline (0 to 30) and oilStopUpline (60 to 100), the smart generator's start
      and stop levels. Matched by range only, never seen changing

    `remaining_time` (minutes) is the hub's own "battery time remaining": 20746 read
    around the moment the app showed 14 d 9 h. It is the stored energy of all packs
    divided by the net discharge power (the 4-byte value just before it, in W): the
    figures matched the 6.8 kWh held by the three packs of that hub (two packs would
    give 4.6 kWh), and it lengthened as solar input cut the net discharge.

    An earlier reading of this record, with power and time fields right after `soc`, was
    wrong: those bytes read 0 or 1 whatever the load, while the app showed 16 to 65 W.
    """

    soc: Annotated[int, "B"]
    charge_state: Annotated[int, "B"]
    total_input_power: Annotated[int, "H"]
    total_output_power: Annotated[int, "H"]
    reserved_1: Annotated[bytes, "4s"]
    remaining_time: Annotated[int, "I"]
    reserved_1b: Annotated[bytes, "1s"]
    charge_limit_max: Annotated[int, "B"]
    discharge_limit_min: Annotated[int, "B"]
    generator_start_soc: Annotated[int, "B"]
    generator_stop_soc: Annotated[int, "B"]
    reserved_2: Annotated[bytes, "8s"]
    total_current: Annotated[int, "B"]


class PowerHubBatteryData(RawData):
    """
    Power Kits LFP battery record (`src 0x03`, cmd set `0x03`, id `0x1A`)

    One record per battery pack, sent with `dsrc` 0x33 for the first pack. Checked
    against the app on a hub with one extra battery: `sn` (16 characters), `soc` (50 %),
    `voltage` (mV), `battery_temperature` and the cell temperatures (34 degrees C = the
    app's 93 F).
    """

    sn: Annotated[bytes, "16s"]
    reserved_16: Annotated[bytes, "21s"]
    soc: Annotated[int, "B"]
    voltage: Annotated[int, "i"]
    current: Annotated[int, "i"]
    battery_temperature: Annotated[int, "b"]
    charge_state: Annotated[int, "B"]
    open_bms_state: Annotated[int, "B"]
    design_capacity: Annotated[int, "i"]
    full_capacity: Annotated[int, "i"]
    remaining_capacity: Annotated[int, "i"]
    cycle_count: Annotated[int, "i"]
    max_cell_voltage: Annotated[int, "i"]
    min_cell_voltage: Annotated[int, "i"]
    max_cell_temperature: Annotated[int, "b"]
    min_cell_temperature: Annotated[int, "b"]
    mos_temperature_1: Annotated[int, "b"]
    mos_temperature_2: Annotated[int, "b"]
    bms_fault: Annotated[int, "B"]
    input_power: Annotated[int, "i"]
    output_power: Annotated[int, "i"]
    remaining_time: Annotated[int, "i"]


class PowerHubMpptData(RawData):
    """Power Hub solar-controller record."""

    reserved_0: Annotated[bytes, "28s"]
    battery_voltage: Annotated[int, "i"]
    battery_current: Annotated[int, "i"]
    battery_power: Annotated[int, "i"]
    pv_voltage_1: Annotated[int, "i"]
    pv_current_1: Annotated[int, "i"]
    pv_power_1: Annotated[int, "i"]
    pv_voltage_2: Annotated[int, "i"]
    pv_current_2: Annotated[int, "i"]
    pv_power_2: Annotated[int, "i"]
    l1_current: Annotated[int, "i"]
    l2_current: Annotated[int, "i"]
    heatsink_temperature_1: Annotated[int, "h"]
    heatsink_temperature_2: Annotated[int, "h"]
    pcb_temperature: Annotated[int, "h"]


class PowerHubDcInData(RawData):
    """
    Power Hub DC-input module record (`src 0x50`, cmd set `0x50`, id `0x20`)

    Only the fields mapped so far; the record continues past `port_disabled`.

    `voltage` (mV), `current` (mA) and `power` (W) are the readings of DC input port 1.
    Matched against the app's card for that port (38.0 V, 1.7 A, 63 W) over a 15-minute
    capture whose readings rose from about 10 W to 63 W.

    `port_disabled` is the state of DC input port 1 (the app's "alternator"): 1 while it
    is switched off in the app and 0 while it is on (polarity confirmed on a real hub:
    switching it off in the app reads 1).

    `cable_length` (in 0.01 ft) and `minimum_voltage` (in 0.1 V) are that port's
    "alternator cable length" and "minimum alternator voltage" settings. Matched by value
    against the app's screens (19 ft, 12.3 V); not yet seen changing.
    """

    reserved_0: Annotated[bytes, "24s"]
    voltage: Annotated[int, "i"]
    current: Annotated[int, "i"]
    power: Annotated[int, "i"]
    reserved_0b: Annotated[bytes, "27s"]
    port_disabled: Annotated[int, "B"]
    reserved_1: Annotated[bytes, "18s"]
    cable_length: Annotated[int, "H"]
    reserved_2: Annotated[bytes, "10s"]
    minimum_voltage: Annotated[int, "H"]


class PowerHubMpptPortData(RawData):
    """
    Power Hub DC input port 2 and 3 switch flags and settings (the app's "solar 01" and
    "solar 02"), in the same record as `PowerHubMpptData`

    Both bytes mirror what the app last wrote to the matching port. Unlike DC input port 1
    and AC battery charging, which use "disabled" flags, these are "enabled" flags: 1
    means the port is on (polarity confirmed on a real hub). Port 3 was seen following its command;
    port 2 is the neighbouring byte, inferred.

    The cable lengths (in 0.01 ft) and minimum voltages (in 0.1 V) are the same two
    settings as on `PowerHubDcInData`. Matched by value against the app's screens (18 ft
    and 12.3 V for both): which of the two belongs to port 2 and which to port 3 is
    assumed from their order, as the app's values were identical.
    """

    reserved_0: Annotated[bytes, "80s"]
    port_2_enabled: Annotated[int, "B"]
    port_3_enabled: Annotated[int, "B"]
    reserved_1: Annotated[bytes, "14s"]
    port_2_cable_length: Annotated[int, "H"]
    reserved_2: Annotated[bytes, "2s"]
    port_3_cable_length: Annotated[int, "H"]
    reserved_3: Annotated[bytes, "14s"]
    port_2_minimum_voltage: Annotated[int, "H"]
    port_3_minimum_voltage: Annotated[int, "H"]


class PowerHubAcData(RawData):
    """
    Power Hub AC module record (`src 0x04`, cmd set `0x04`, id `0x06`)

    `input_voltage` (mV), `input_current` (mA) and `input_power` (W) are the AC input,
    and `output_voltage`, `output_current` and `output_power` the AC output, which read 0
    while the AC output port is off. `input_power` is the "AC" figure the app shows and
    counts into its "Input"; `output_power` counts into its "Output". Matched on a real
    hub: `input_power` followed the app's AC reading over 75 samples (r = 0.84, the app
    updates once a second and these packets arrive every 1.3 s), and `output_power`
    read 7 to 8 W with a load on the AC output.

    The AC output port is on while `output_voltage` is not 0. (The switch used to read
    byte 30, which is the third byte of that voltage and only reads 1 for 65 to 130 V,
    which broke it on 230 V grids.)

    `ac_input_current` is the AC input current limit in amps, about 1.5 s behind the
    app. Setting 1 A reads back as 2 A, so the hub's effective minimum looks to be 2 A.

    `ac_charging_current` is the AC charging current setting in amps, about 1 s behind
    the app (confirmed: it followed every write of a charging slider test). The app's
    charging slider can't go above the input limit.

    `battery_charging_disabled` is 1 while AC battery charging (the app's "AC charging"
    switch) is switched off in the app, 0 while it is on, like the other input settings.

    `power_supply_mode` is the app's "AC power supply mode": 1 prioritizes the grid and 2
    the battery. It follows the app's changes within about two seconds.
    """

    reserved_0: Annotated[bytes, "16s"]
    input_voltage: Annotated[int, "i"]
    input_current: Annotated[int, "i"]
    input_power: Annotated[int, "i"]
    output_voltage: Annotated[int, "i"]
    output_current: Annotated[int, "i"]
    output_power: Annotated[int, "i"]
    reserved_1: Annotated[bytes, "23s"]
    ac_charging_current: Annotated[int, "B"]
    battery_charging_disabled: Annotated[int, "B"]
    reserved_2: Annotated[bytes, "2s"]
    ac_input_current: Annotated[int, "B"]
    reserved_3: Annotated[bytes, "12s"]
    power_supply_mode: Annotated[int, "B"]


class PowerHubDcOutData(RawData):
    """
    Power Hub DC-output module record (`src 0x51`, cmd set `0x51`, id `0x20`)

    Only the fields mapped so far. The DC output port (the app's 12/24 V output toggle) is
    on while `output_enabled` is 1 or `output_marker` is 0. Newer firmware (seen with the
    48 V module) sets `output_enabled` 2.5 s after the app's write and leaves
    `output_marker` at 15000; older firmware flips `output_marker` from 15000 to 0 and
    leaves `output_enabled` at 0. Checked over ten captures: both stay off/0 while the
    port is off.

    `measured_voltage` (mV), `measured_current` (mA) and `power` (W) are the DC output's
    own readings, matched against the app's "Output" with nothing on the AC output: `power`
    read 0, 3, 4 and 6 W as the app did (125 mA is 3 W, 180 mA is 4 W, 235 mA is 6 W) and
    the voltage sat at 26.4 V with the 24 V output selected. Under a load of about 100 W
    they read 26.39 V and 3.8 to 3.9 A at 24 V, and 13.6 V and 7.2 to 7.7 A at 12 V, with
    the app showing 95 to 105 W and "12/24V (26.4V)" or "(13.6V)". `power` is always
    `measured_voltage` times `measured_current`, rounded down. There is one port for both
    voltages: `output_voltage` only selects 12 V or 24 V. Right after the output is
    switched off the voltage can read about 1 V for a moment, and 0.15 V while off.

    `output_voltage` is the app's "DC output voltage" selection: 0 for 12 V and 1 for 24 V.
    """

    reserved_0: Annotated[bytes, "16s"]
    output_marker: Annotated[int, "I"]
    reserved_1: Annotated[bytes, "16s"]
    measured_voltage: Annotated[int, "i"]
    measured_current: Annotated[int, "i"]
    power: Annotated[int, "i"]
    reserved_2: Annotated[bytes, "15s"]
    output_enabled: Annotated[int, "B"]
    output_voltage: Annotated[int, "B"]


class PowerHubDc48vData(RawData):
    """
    Power Hub 48 V output module record (`src 0x12`, cmd set `0x12`, id `0x0A`)

    One record per module, sent with the module's slot (1 to 3) as `dsrc`. The low two
    bits of `port_states` are the on/off state of the module's two ports the app lists as
    "01" (bit 0) and "02" (bit 1). They follow the app's switches about two seconds after
    the write, and the other bits read 0x60 or 0x70 (checked over three modules and every
    on/off change of each port).

    `port_1_current` (mA) and `port_1_power` (W) were matched against the app's tile for
    port "01" with a load on that port only (nothing on port "02", 0 W and 0.0 A on the
    app): 7 W and 0.1 A, then 25 to 27 W and 0.5 A, with the same values in the record
    about 1.5 s earlier than the app showed them. It isn't known whether the record has a
    second set of fields for port "02" or whether these are the whole module's, as a load
    on port "02" hasn't been captured. The current reads a spike of 1.6 A for a moment
    right after the port turns on. The record also holds the module's serial number, two
    values near 56 V that sag to 52 to 54 V under load (probably bus voltages, not shown by
    the app) and other measurements that aren't mapped
    """

    reserved_0: Annotated[bytes, "41s"]
    port_1_current: Annotated[int, "H"]
    reserved_1: Annotated[bytes, "17s"]
    port_1_power: Annotated[int, "H"]
    reserved_2: Annotated[bytes, "6s"]
    port_states: Annotated[int, "B"]


class PowerHubChargerData(RawData):
    """
    Power Hub charger record (`src 0x02`, cmd set `0x02`, id `0x04`), sent by the module
    with the serial number `M1095-PSDL-...`. Not used by the driver yet

    Compared with the EcoFlow web API's fields for this module (as listed by the
    ioBroker.ecoflow-mqtt adapter's power kit page) and with the pack's own record:

    - `battery_current` (mA) and `bms_charge_current` (mA) are the charger's current
      readings (batCurr, bmsChgCurr: 0.31 A and 0.32 A on the web API at idle, and
      `bms_charge_current` follows the pack's current smoothly while charging)
    - `bus_voltage` and `charger_battery_voltage` (mV) read 26 to 29 V and 55 V at idle,
      like busVol (29.22 V) and chgBatVol (55.03 V); the second follows the pack's
      voltage while charging
    - `temperature` is dcTemp in degrees C (31 to 43 here, 38 on the web API)
    - `charge_state` is chgDsgState (bits 0-1: 0 idle, 1 discharging, 2 charging): 2 while
      the hub charges from AC, 0 while idle, 1 seen once
    - `fan_level` (fanLevel, 0 to 3) reads 2 and `charge_input_type` (chgInType, 1 is AC)
      reads 1 in every capture, as on the web API
    - `charge_allowed` is 1 whenever a battery is connected (chrgFlag, "allowed to
      charge")
    - `unidentified_code` reads 4 whenever AC charges a connected battery and 0, 2, 3 or 5
      otherwise. It is NOT chgType, whose values are 1 for AC, 2 adapter and 3 solar
      (the web API showed AC charging); no byte of this record was found for that

    The web API's errCode, warnCode, eventCode and protectState (bits: 0 high temperature,
    1 low temperature, 2 overload, 3 charging exception, 4 fan exception, 5 communication
    exception, 6 BMS failure) all read 0, and so does every other byte of this record
    that no field above covers, in all eleven captures. No fault was ever captured, so
    none of them could be located.
    """

    reserved_0: Annotated[bytes, "28s"]
    battery_current: Annotated[int, "I"]
    bus_voltage: Annotated[int, "H"]
    unidentified_code: Annotated[int, "B"]
    reserved_1: Annotated[bytes, "1s"]
    temperature: Annotated[int, "B"]
    reserved_2: Annotated[bytes, "1s"]
    fan_level: Annotated[int, "B"]
    charge_input_type: Annotated[int, "B"]
    charge_state: Annotated[int, "B"]
    reserved_3: Annotated[bytes, "5s"]
    bms_charge_current: Annotated[int, "H"]
    reserved_4: Annotated[bytes, "2s"]
    charger_battery_voltage: Annotated[int, "H"]
    reserved_5: Annotated[bytes, "2s"]
    charge_allowed: Annotated[int, "B"]
