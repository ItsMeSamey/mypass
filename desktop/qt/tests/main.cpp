#include "linked.hpp"
int main(int argc, char **argv) {
  QApplication app(argc, argv);
  if (app.platformName() != "offscreen")
    return 2;
#ifdef MP_SHARED_STYLE
  app.setStyle(new smallthingz::SharpMenuStyle);
#endif
  QTemporaryDir temp(QDir::tempPath() + "/mypass-qt-XXXXXX");
  if (!temp.isValid())
    return 2;
  const bool core = mp::coreTest(temp.filePath("fixture.mypass").toUtf8());
  const bool ui = mp::productPathTest(temp.path());
  const bool identity = mp::boundIdentityTest(temp.path());
  return core && ui && identity ? 0 : 1;
}
