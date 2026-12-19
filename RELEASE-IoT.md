BLUETTI IoT for Home Assistant, based on official v1.0.6.

- Includes upstream OAuth fixes, BLE updates and localized entity names.
- Retains MQTT, battery pack telemetry, UPS controls and six time slots from the IoT branch.
- Keeps the bluetti domain and entity identifiers. Install only one edition at a time.

Back up Home Assistant, add https://github.com/desalvo/bluetti-home-assistant to HACS as an Integration, select this release and restart. The main branch contains the official code only. The optional bluetti.zip contains the contents of custom_components/bluetti for manual installation.

Static and simulated checks only. Physical hardware and live Home Assistant validation are pending. If a schedule write fails, confirm both times in the BLUETTI app.
