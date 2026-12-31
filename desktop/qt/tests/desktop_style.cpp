// SPDX-License-Identifier: MIT
#include "../desktop_style.hpp"

int main(int argc, char **argv) {
  QApplication app(argc, argv);
  if (app.platformName() != "offscreen") return 2;
  auto *nativeStyle = app.style();
  smallthingz::DesktopUi ui(app, mp::desktopThemeOptions());
  if (app.style() != nativeStyle) return 3;

  QFont base = app.font();
  base.setPixelSize(18);
  const auto title = mp::headingFont(base, 1.25);
  if (!title.bold() || title.pixelSize() != 23 || title.family() != base.family() ||
      mp::captionFont(base).pixelSize() != 17) return 4;
  base.setPointSizeF(10.5);
  if (!qFuzzyCompare(mp::headingFont(base, 1.25).pointSizeF(), 13.125) ||
      !qFuzzyCompare(mp::captionFont(base).pointSizeF(), 9.5)) return 5;
  base.setPointSizeF(8);
  if (!qFuzzyCompare(mp::captionFont(base).pointSizeF(), 8.)) return 6;
  return 0;
}
