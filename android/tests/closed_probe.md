# Encrypted inbox check

With the MyPass-capable libmysync installed, run this as the signed-in Linux user. On Android, run the second command from an authorized shell with the system DUMP permission.

```sh
python3 android/tests/kv_status.py
am broadcast --user 0 -a dev.mypass.KV_STATUS -n app.itsmesamey.mypass/dev.mypass.ProbeControl
```

For a pair of devices, each should report one local and one remote snapshot and the same tag. This compares encrypted bytes. It cannot prove fresh delivery, unlock success or that a specific entry was merged.

## Legacy closed-app round trip

This test requires the older MySync build with the `kv --probe-*` diagnostics. The unified GUI, provider and wake launcher no longer exposes these commands. Use the inbox check on those builds.

Use a paired phone and Linux desktop with the updated Centeral provider and watcher running. Leave MyPass closed on both devices. Android must allow normal receiver delivery. A force-stopped app cannot receive the event.

Only the Android system DUMP permission can arm, check or clear the probe. On the phone, run in an authorized shell.

```sh
am broadcast -n app.itsmesamey.mypass/dev.mypass.ProbeControl -a dev.mypass.CLEAR
am broadcast -n app.itsmesamey.mypass/dev.mypass.ProbeControl -a dev.mypass.ARM
```

Expect OFF then ARMED. Within five minutes, run on Linux as the signed-in user with absolute paths to the installed helpers.

```sh
python3 closed_probe.py /path/to/mysync /path/to/mypass-sync
```

Wait for PUBLISHED, WATCHER_RECEIVED and ROUND_TRIP_VERIFIED. Check the phone for DELIVERED and always clear its slot afterward, including after a failed run.

```sh
am broadcast -n app.itsmesamey.mypass/dev.mypass.ProbeControl -a dev.mypass.STATUS
am broadcast -n app.itsmesamey.mypass/dev.mypass.ProbeControl -a dev.mypass.CLEAR
```

- The control receiver runs in its own process. STATUS reads only the local diagnostic state. The normal signed Centeral watcher event wakes MyPass through PasswordsChanged.
- The probe has a separate app ID, an account-only resource and disposable private vault directories. A fixed public test password protects only synthetic data. A new random marker prevents a stale reply passing.
- Linux clears its slot on exit. CLEAR removes the phone slot. A timeout ends authorization, but does not erase replicated records. Diagnostic registration and deletion records can remain.
- This tests delivery through the installed watcher, receiver and encrypted vault exchange. It does not test unlocking a personal vault or syncing personal logins while locked.
