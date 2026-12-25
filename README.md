Miscellaneous tools and scripts for reverse engineering Sony's E-mount lens protocol

I'll organize/document this better later - but take a look at my libsigrokdecode repo along with my sigrok_dumps repo

For a decoder that runs without sigrok-cli or PulseView, use `emount_decode.py`. It reads the
`.sr` captures directly, verifies the frame checksums, and can emit the same annotation lines
that `emount_plotdata.py` parses (`--sigrok`). It also reports the cadence of the status
exchange — on the five A6000 captures here that is 16.684 ms (59.94 Hz).
