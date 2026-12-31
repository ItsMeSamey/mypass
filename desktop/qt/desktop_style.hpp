// SPDX-License-Identifier: MIT
#pragma once
#include <smallthingz/desktop_ui.hpp>

namespace mp {
inline smallthingz::DesktopThemeOptions desktopThemeOptions() {
  smallthingz::DesktopThemeOptions options;
  options.stylePolicy = smallthingz::DesktopStylePolicy::Native;
  options.systemChromePolicy = smallthingz::DesktopSystemChromePolicy::KdeFallbackOnly;
  return options;
}

// Qt returns -1 for pointSizeF() when the platform specifies a pixel font.
// Keep the native units and family, including fractional point sizes.
inline QFont headingFont(QFont base, qreal scale) {
  if (base.pixelSize() > 0)
    base.setPixelSize(qMax(1, qRound(base.pixelSize() * scale)));
  else if (base.pointSizeF() > 0)
    base.setPointSizeF(base.pointSizeF() * scale);
  base.setBold(true);
  return base;
}

inline QFont captionFont(QFont base) {
  if (base.pixelSize() > 0)
    base.setPixelSize(qMax(1, base.pixelSize() - 1));
  else if (base.pointSizeF() > 0)
    base.setPointSizeF(qMax(8., base.pointSizeF() - 1));
  return base;
}
} // namespace mp
