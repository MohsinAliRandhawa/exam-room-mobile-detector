# Exam Room Mobile Detector

![Exam Room Mobile Detector live signal map](assets/exam-room-mobile-detector.jpg)

A passive tool that helps spot mobile phones active nearby during an exam. It only observes. It never jams signals and never blocks anyone's connection.

It runs on a Linux laptop and opens a live map in the browser with three views:

- **Nearby Routers** — Wi-Fi networks around the laptop, placed by live signal strength. Each access point (BSSID) is shown separately, so the same name on 2.4 GHz and 5 GHz appears as two entries. Distance is an estimate from signal strength.
- **My Network Devices** — devices on the same network, placed and coloured by ping response time (fast, medium, slow), not by signal. No IP addresses are shown. A MAC address is shown only when the operating system actually reports it.
- **Camera** — live mobile phone detection through the laptop camera. Only mobile phones are detected. The preview stays clean, with no overlay text except the phone box.

## Camera detection rule

- At 8% phone confidence the tool treats it as suspicion only. It re-checks the suspected region with zoomed and brightened frames. No screenshot is taken.
- A screenshot is saved only when a phone is confirmed at 55% confidence or above, with one small beep per screenshot. There is no alarm.
- Screenshots appear in a side list with the latest on top.
- The camera model is a pretrained COCO-SSD (lite_mobilenet_v2) bundled in the `model/` folder and running offline in the browser. It was not trained from scratch. Video stays on the laptop.

## Honest limits

- One laptop Wi-Fi card cannot give true direction, floor, or a real room map. That would need multiple receivers, so this tool never claims direction or floor.
- Distance from signal strength is an estimate, not a measurement.
- A phone using mobile data with Wi-Fi and Bluetooth off cannot be caught by the network views. The camera view can still see it if it is visible.
- Network device counts mean devices that responded, not a guaranteed router total.

There is no Bluetooth mode, no floor view, and no direction mode, because one laptop cannot honestly provide them.

## Run it (Linux / Ubuntu)

1. Download or clone this repository into a new empty folder. Keep the `model/` folder next to `app.py`.
2. Open a terminal in that folder and run:

```bash
python3 app.py
```

3. The browser opens by itself. Keep the terminal open while using it and press Ctrl+C to stop.

Only the Python standard library is used, so nothing needs to be installed with pip. No internet is required, including for Camera mode. Make sure laptop Wi-Fi is on and connected for the My Network Devices view. If `nmcli` is missing, install it with `sudo apt install network-manager`.

The terminal also prints a local address so the map can be opened from a phone browser on the same network. Phone browsers may block the camera over plain HTTP, so use Camera mode on the laptop.

## Tech

Python standard library server, JavaScript frontend, TensorFlow.js with a pretrained COCO-SSD model running offline in Web Workers.

## License

MIT. See [LICENSE](LICENSE).
