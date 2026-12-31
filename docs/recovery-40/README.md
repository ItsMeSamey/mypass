# Desktop 40 and Android 27 recovery

Desktop, Rust core and browser source came from archived edits in
`ca5e5387969ea8066e1d66758ad1fc90865fdfc8` (tree `eb7059e5e41982c939932c007fab32d76bf21ddf`).
All 11 browser files match the installed companion preserved at `61101de2abb4a127c44adb96cb118309e2731e8a`,
subtree `497d2e563c09a0c687126600cfbc53e7597d1e00`. The merge retains main's
storage, license and exact preview sizing changes. Android in this checkpoint is still version 5.

The original local commit was recorded as `b3eeb85` after packaging, with parent
`ab9e298`. Neither full object nor either build-time worktree has been recovered.
The Android build preceded the last desktop edits. Desktop reused a previously compiled
Rust archive. These source trees cannot establish binary reproducibility.

## Dependencies

* The release recipe pinned [SmallThingz/ui](https://github.com/SmallThingz/ui/tree/b70dfc474b8cca1abb09a919369a6d102a83270f),
  tree `99a61c6f223628ba2c626e7366db905dca8bacc9`. Archive SHA-256
  `d3e30ddb7a6908bcc8decad7c46cba2e650e5f780e5965b64dcdbd28be0ae720` was verified.
  Local modifications to the sibling UI checkout are unknown.
* Desktop used libmysync.so.1 from libmysync 1.0.0-5. This directory preserves its
  installed header and pkg-config file for reference. The recorded library revision
  was `01ce169` based on [ItsMeSamey/mysync](https://github.com/ItsMeSamey/mysync/tree/c04bb0418325eebc0d166381d518ef071efc3c21).
  Local packaging revision `9040f47` advertised mysync-client-vault=1. The public base
  alone lacks the vault implementation. The [source patch](mysync-vault.patch) restores the vault API and capability checks
  from archived edits against that exact base. The dependency list in Cargo.lock was
  reconstructed from the manifest and locked versions. The resulting header matches
  the installed header byte for byte. Applying the patch to the base index produced tree
  `3c24a61e9f12ec3a038dd9a6a14e7046d3d94b3b`. This is a reconstruction, with
  no build or runtime verification. Apply from the MySync repository root using
  `git apply /path/to/mysync-vault.patch` on the linked base only.
* Android used the mysync-client Gradle module. Its exact revision and resolved UI checkout
  remain unverified.

## Artifact SHA-256

The desktop package, executable, shared library and header were rehashed during recovery.
The other hashes are from release records.

| Artifact | SHA-256 |
| --- | --- |
| DC /usr/bin/mypass | 4bf11cfc2d7d0201e9c6ac68b7497165247cf1a0a5729c9f855793a06d630b6d |
| itsmesamey.mypass-0.1.0-40-x86_64.pkg.tar.zst | 039b8440bff34f8c844473637ed01805470d2d4e720be70f70bcc0007e421434 |
| MyPass-27.apk, signed | 33f952d9a834a61df8110083baa27b667162d49359e53655f17a2caa801bcf2d |
| Android 27 unsigned APK | 3e20d044a132aa8e56146b0d97e71c0d1a7c63ddefe2a258fcf3e6d7dfe1ad40 |
| DC /usr/lib/libmysync.so.1 | 88cc8d3427e04cbf4a682f9e8d45f59c3d81e3dcfda723d4af9eb35a653f0d87 |
| libmysync-1.0.0-5-x86_64.pkg.tar.zst | 78fda52dd0c7cf1b8d37e2a8c6fcd40e46521296465ecd295eccfc0367c6c601 |
| DC /usr/include/mysync.h | f78f27848104ddae4d9d25ab2197bf8b83dda7f8df5eb473ca2f362da4fd4f61 |
