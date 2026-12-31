# UI and search validation after build approval

Use an isolated synthetic UI harness with networking disabled. Compare with
`499cd29` using the same shared UI revision, compiler settings and hardware.
Keep the original recovery artifacts untouched. No personal data is needed.

## Geometry

Run ToolbarLayoutTest, ToolbarMeasureTest, VaultSearchTest and the Qt
native-desktop-style fixture first. Exercise both layout directions at 240,
320, 360 and 620 dp, 435 dpi and a standard integer density, with font scales
1, 1.3 and 2. Include asymmetric cutouts, gesture navigation, the keyboard,
and resizing while search is active. Check that each control remains reachable,
the search caret is visible, the lock action stays available, and the header
background covers both rows. Inspect the main list, Logins and duplicate review.
Use both light and dark palettes. Check Qt on a native desktop as well as
offscreen, with point and pixel fonts, focus rings and high contrast enabled.

## Search and rendering

Generate 1,000 and 10,000 synthetic rows using numbered example.invalid
hosts. Give every fourth row three origins and repeat usernames across groups.
Include missing fields, Unicode folds, ties and exact matches in the last key.
Replay empty, prefix, substring, transposed, absent and 128-character queries
with fuzzy matching on and off. Verify identical ordered IDs, group counts,
folds and selection before comparing performance.

After five warmups, alternate baseline and candidate for 30 runs per case.
Report median and p95 input-to-present latency separately from ranking CPU
time. Record allocations per query, post-GC retained heap, peak RSS/PSS and
missed frames. Use Perfetto frame timelines and allocation sampling on a
synthetic Android target. Use Qt event timing, perf stat and heaptrack on
Linux in separate passes. Record graphics memory only where the platform
exposes it. Check for writes during typing with preferences held constant.
Investigate any correctness difference or repeatable regression before release.

## Library and package checks

Keep Qt Widgets and Network on the desktop and the existing OkHttp host and
public-suffix rules on Android. Replacing those rules needs matching Unicode,
IP, trailing-dot and multi-origin fixtures. Android currently uses Java ZXing
for bitmap decoding and encoding and ZXing-C++ for live frames. Compare format
coverage, round trips and camera latency before considering consolidation.
Check release APK contents by ABI, stripped ELF sizes and dynamic dependencies
against the public NDK surface. Compare installed libraries with desktop
package dependencies before adding any bundled copy.
