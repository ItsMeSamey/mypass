#pragma once
#include "window.hpp"
#include <QProcess>

namespace mp {
inline QByteArray hexId(Id id) {
  return QByteArray(reinterpret_cast<const char *>(id.data()), 16).toHex();
}
struct VaultChoice { QByteArray slot; Id origin; };
struct Catalog {
  QList<VaultChoice> vaults;
  QByteArray selected;
  bool unavailable = false;
};
inline bool parseCatalog(const QByteArray &wire, Catalog &out) {
  if (wire.size() > 65536) return false;
  QJsonParseError error;
  const auto doc = QJsonDocument::fromJson(wire, &error);
  const auto obj = doc.object();
  if (error.error != QJsonParseError::NoError || obj.size() != 3 ||
      !obj.value("vaults").isArray() ||
      !obj.value("remembered_unavailable").isBool() ||
      !(obj.value("selected").isString() || obj.value("selected").isNull())) return false;
  Catalog next;
  next.unavailable = obj.value("remembered_unavailable").toBool();
  const auto choices = obj.value("vaults").toArray();
  if (choices.size() > 256) return false;
  QSet<QByteArray> seen;
  for (const auto &value : choices) {
    const auto item = value.toObject();
    if (item.size() != 2 || !item.value("slot").isString() ||
        !item.value("origin").isString()) return false;
    auto slot = item.value("slot").toString().toUtf8();
    auto hex = item.value("origin").toString().toUtf8();
    if (!validSlot(slot) || seen.contains(slot) || hex.size() != 32) return false;
    auto bytes = QByteArray::fromHex(hex);
    if (bytes.size() != 16 || bytes.toHex() != hex || readId(bytes.constData()) == Id{}) return false;
    seen.insert(slot);
    next.vaults.append({slot, readId(bytes.constData())});
  }
  if (obj.value("selected").isString()) {
    next.selected = obj.value("selected").toString().toUtf8();
    if (!seen.contains(next.selected) || next.unavailable) return false;
  }
  out = std::move(next);
  return true;
}
class VaultShell final : public QWidget {
  QWidget options;
  QComboBox selector;
  QProgressBar registryProgress;
  QPushButton create{"Create a vault"}, refresh{"Check for vaults"}, switchVault{"Switch vault"};
  QLabel banner;
  QStackedWidget stack;
  QLabel welcome, intro;
  QVBoxLayout *layout;
  QProcess service;
  QTimer deadline;
  QByteArray response, slot;
  Id origin{};
  Catalog catalog;
  Window *current = nullptr;
  QSet<const QObject*> connectorNavigationOwners;
  bool ready = false, overflow = false, closing = false;
  bool selecting = false, choosing = false, personalUnavailable = false;
  static QString title(const QByteArray &name) {
    if (name == "personal") return "Personal vault";
    if (name == "work") return "Work vault";
    return "Vault " + QString::fromLatin1(name.mid(6, 8));
  }
  const VaultChoice *choice(const QByteArray &name) const {
    for (const auto &v : catalog.vaults) if (v.slot == name) return &v;
    return nullptr;
  }
  bool hibernatePending=false;
  std::function<void()> hibernateExit;
  void controls() {
    if(hibernatePending){if((!current||current->canSwitch())&&service.state()==QProcess::NotRunning&&hibernateExit)hibernateExit();return;}
    const bool change = ready && service.state() == QProcess::NotRunning &&
                        (!current || current->canSwitch());
    stack.setVisible(current);
    welcome.setVisible(!current);
    const bool loading = !current && service.state() != QProcess::NotRunning;
    registryProgress.setVisible(loading);
    intro.setVisible(!current && !intro.text().isEmpty());
    layout->setStretch(0, current ? 0 : 1);
    layout->setStretch(layout->count()-1, current ? 0 : 1);
    banner.setVisible(!banner.text().isEmpty());
    selector.setVisible(!catalog.vaults.isEmpty() && (!current || choosing));
    selector.setEnabled(change);
    switchVault.setVisible(current && current->canShowVaultActions() && catalog.vaults.size() > 1 && !choosing);
    switchVault.setEnabled(change);
    create.setText(catalog.vaults.isEmpty() && !catalog.unavailable && !personalUnavailable
                       ? "Create a vault" : "Create another vault");
    const bool creating = current && current->isCreating();
    create.setVisible((!current && ready && !loading) || choosing);
    create.setDefault(!current);
    refresh.setText(creating || choosing ? "Cancel" : "Check for vaults");
    refresh.setToolTip(choosing ? "Keep the current vault" : creating ? "Cancel vault creation" : "Search again for local MyPass vaults");
    create.setEnabled(change);
    refresh.setEnabled(service.state() == QProcess::NotRunning && (!current || current->canSwitch()));
    refresh.setVisible((!current && !loading) || choosing || (creating && current->canShowVaultActions() &&
                        (!catalog.vaults.isEmpty() || catalog.unavailable)));
    options.setVisible(!current || (current->canShowVaultActions() &&
                       (choosing || catalog.vaults.size()>1 || (creating && !catalog.vaults.isEmpty()) || catalog.unavailable)));
  }
  void discard() {
    if (current) {
      layout->insertWidget(3, &options, 0, Qt::AlignHCenter);
      stack.removeWidget(current);
      delete current;
      current = nullptr;
    }
    slot.clear(); origin = {}; choosing = false;
  }
  void open(const QByteArray &name, Id expected, bool fresh) {
    if (current && !current->canSwitch()) return;
    auto directory = std::make_unique<VaultDir>(name);
    if (directory->inspect() != (fresh ? Presence::Absent : Presence::Existing)) {
      banner.setText("Vault location changed or is unsafe. No vault was opened.");
      controls();
      return;
    }
    const auto ownedName = name;
    discard();
    banner.clear();
    slot = ownedName; origin = expected;
    current = new Window(std::move(directory), fresh, expected);
    current->setConnectorNavigation(!connectorNavigationOwners.isEmpty());
    current->setVaultName(title(slot));
    current->revokeSsh = [this]{ if (revokeSsh) revokeSsh(); };
    current->anotherVault = [this]{ startCreate(); };
    current->switchState = [this](bool) { controls(); };
    current->authenticatedVault = [this](Id authenticated) {
      if (closing || authenticated == Id{} ||
          (origin != Id{} && origin != authenticated)) return;
      origin = authenticated;
      // Re-selecting the same authenticated vault takes the registry's exclusive
      // lock just as the sync worker needs a shared lock.
      const auto *known=choice(slot);
      if (catalog.selected==slot && known && known->origin==origin) return;
      invoke({"select", QString::fromLatin1(slot), QString::fromLatin1(hexId(origin))}, true);
    };
    current->addVaultActions(&options);
    stack.addWidget(current);
    stack.setCurrentWidget(current);
    if (auto *password = current->findChild<QLineEdit *>("password"))
      password->setFocus(Qt::OtherFocusReason);
    controls();
  }
  void startCreate() {
    if (!ready || (current && !current->canSwitch())) return;
    QByteArray name = "personal";
    if (!catalog.vaults.isEmpty() || catalog.unavailable || personalUnavailable ||
        VaultDir(name).inspect() != Presence::Absent)
      name = "vault-" + hexId(token());
    open(name, {}, true);
  }
#ifdef MYPASS_TEST_HARNESS
  inline static bool fixtureInstalledRegistry=false;
#endif
  void invoke(const QStringList &args, bool selectingNow = false) {
    if (closing || service.state() != QProcess::NotRunning) return;
    selecting = selectingNow;
    response.clear(); overflow = false;
#ifdef MYPASS_TEST_REGISTRY
    service.setProgram(fixtureInstalledRegistry?QStringLiteral("/usr/bin/mypass"):QStringLiteral(MYPASS_TEST_REGISTRY));
#elif defined(MYPASS_SYNC_FIXTURE)
    service.setProgram(QCoreApplication::applicationFilePath());
#else
    service.setProgram("/usr/bin/mypass");
#endif
    service.setArguments(QStringList{"registry"}+args);
    service.start(QIODevice::ReadOnly);
    deadline.start(3000);
    controls();
  }
  void apply(Catalog next, bool selectedByAuth) {
    catalog = std::move(next);
    ready = true;
    // An empty locator catalog does not prove a previously occupied Personal
    // slot is absent. Keep registry wire semantics; independently inspect
    // the default slot as the creation gate already does.
    personalUnavailable = catalog.vaults.isEmpty() && catalog.selected.isEmpty() &&
        !catalog.unavailable && VaultDir("personal").inspect() != Presence::Absent;
    {
      QSignalBlocker block(&selector);
      selector.clear();
      for (const auto &v : catalog.vaults) selector.addItem(title(v.slot), v.slot);
      selector.setPlaceholderText("Choose an existing vault");
      selector.setCurrentIndex(selector.findData(slot.isEmpty() ? catalog.selected : slot));
    }
    if (catalog.unavailable) {
      banner.setText("The remembered vault is unavailable. Choose an existing vault or create a new one explicitly.");
    } else if (personalUnavailable) {
      banner.setText("Personal vault is unavailable. Restore it or create another vault explicitly.");
    } else if (selectedByAuth) {
      banner.setText(catalog.selected == slot ? QString() : "Vault unlocked, but selection was not remembered.");
    } else banner.clear();
    if (!selectedByAuth && current && current->canSwitch() && origin != Id{}) {
      const auto *known = choice(slot);
      if (!known || known->origin != origin) {
        discard();
        banner.setText("The previous vault is unavailable or changed. Choose a vault explicitly.");
        controls();
        return;
      }
    }
    if (!selectedByAuth && !current && !catalog.unavailable && !personalUnavailable) {
      if (const auto *known = choice(catalog.selected)) open(known->slot, known->origin, false);
      else if (catalog.vaults.size() == 1) {
        const auto &only = catalog.vaults.first();
        open(only.slot, only.origin, false);
      } else if (catalog.vaults.isEmpty() && catalog.selected.isEmpty()) {
        // Selecting the default opens the form. Only submission creates the file.
        open("personal", {}, true);
      }
    }
    const bool recovery = catalog.unavailable || personalUnavailable;
    welcome.setText(catalog.vaults.isEmpty() ? (recovery ? "Vault unavailable" : "Welcome to MyPass")
                                            : "Choose a vault");
    intro.setText(catalog.vaults.isEmpty() ? (recovery ? QString() : QStringLiteral("Store passwords in an encrypted vault."))
                                         : QStringLiteral("Select a local vault."));
  }
public:
  explicit VaultShell() {
    setWindowTitle("MyPass");
    layout = new QVBoxLayout(this);
    layout->setContentsMargins(0,0,0,0);
    layout->setSpacing(0);
    layout->addStretch();
    welcome.setFont(headingFont(welcome.font(),1.8));
    welcome.setAlignment(Qt::AlignCenter);
    welcome.setWordWrap(true);
    intro.setAlignment(Qt::AlignCenter);
    intro.setWordWrap(true);
    intro.setContentsMargins(0, 0, 0, 12);
    layout->addWidget(&welcome);
    layout->addWidget(&intro);
    // This group also lives inside the unlock form when switching vaults.
    auto bar = new QVBoxLayout(&options);
    bar->setContentsMargins(0,0,0,0);
    create.setFlat(true); refresh.setFlat(true); switchVault.setFlat(true);
    selector.setObjectName("vaultSelector");
    selector.setAccessibleName("Existing vault");
    create.setObjectName("createVault");
    refresh.setObjectName("openExistingVault");
    switchVault.setObjectName("switchVault");
    for (auto *b : {&create, &refresh, &switchVault})
      b->setMinimumHeight(fontMetrics().height()+10);
    registryProgress.setObjectName("vaultRegistryProgress");
    registryProgress.setAccessibleName("Checking local vaults");
    registryProgress.setRange(0,0);
    registryProgress.setTextVisible(false);
    registryProgress.setFixedHeight(3);
    bar->addWidget(&registryProgress);
    bar->addWidget(&selector);
    for (auto *button : {&switchVault, &create, &refresh})
      bar->addWidget(button, 0, Qt::AlignHCenter);
    layout->addWidget(&options, 0, Qt::AlignHCenter);
    banner.setObjectName("vaultRegistryStatus");
    banner.setWordWrap(true); banner.setTextFormat(Qt::PlainText);
    banner.setAlignment(Qt::AlignCenter);
    layout->addWidget(&banner);
    layout->addWidget(&stack, 1);
    layout->addStretch();
    deadline.setSingleShot(true);
    connect(&deadline, &QTimer::timeout, this, [this] { overflow = true; service.kill(); });
    auto drain = [this] {
      const auto bytes = service.readAllStandardOutput();
      if (bytes.size() > 65536 - response.size()) { overflow = true; service.kill(); }
      else response.append(bytes);
    };
    connect(&service, &QProcess::readyReadStandardOutput, this, drain);
    connect(&service, &QProcess::readyReadStandardError, this, [this] { service.readAllStandardError(); });
    connect(&service, &QProcess::errorOccurred, this, [this](QProcess::ProcessError) {
      if (closing) return;
      deadline.stop();
      if (!current) intro.clear();
      banner.setText("Vault registry unavailable. Existing vaults were not changed.");
      if (!selecting) ready = false;
      controls();
    });
    connect(&service, &QProcess::finished, this, [this, drain](int code, QProcess::ExitStatus status) {
      deadline.stop(); drain();
      Catalog next;
      if (closing) return;
      if (!overflow && status == QProcess::NormalExit && !code && parseCatalog(response, next))
        apply(std::move(next), selecting);
      else {
        if (!current) intro.clear();
        banner.setText(selecting ? "Vault unlocked, but selection could not be remembered."
                                : "Could not verify existing vaults. No vault was created or opened.");
        if (!selecting) ready = false;
      }
      controls();
    });
    connect(&switchVault, &QPushButton::clicked, this, [this] {
      choosing = true;
      controls();
      selector.setFocus(Qt::OtherFocusReason);
    });
    connect(&create, &QPushButton::clicked, this, [this] { startCreate(); });
    connect(&refresh, &QPushButton::clicked, this, [this] {
      if (choosing && current) {
        choosing = false;
        controls();
        switchVault.setFocus(Qt::OtherFocusReason);
        return;
      }
      if (current && current->isCreating() && current->canSwitch()) discard();
      invoke({"list"});
    });
    connect(&selector, &QComboBox::activated, this, [this](int i) {
      const auto *known = choice(selector.itemData(i).toByteArray());
      if (known && (known->slot != slot || known->origin != origin))
        open(known->slot, known->origin, false);
      QSignalBlocker block(&selector);
      selector.setCurrentIndex(selector.findData(slot));
      choosing = false; controls();
    });
    welcome.setText("MyPass");
    intro.clear();
    controls();
    invoke({"list"});
  }
  void beginConnectorNavigation(const QObject *owner) {
    connectorNavigationOwners.insert(owner);if(current)current->setConnectorNavigation(true);
  }
  void endConnectorNavigation(const QObject *owner) {
    connectorNavigationOwners.remove(owner);if(current)current->setConnectorNavigation(!connectorNavigationOwners.isEmpty());
  }
  void explicitDesktopNavigation() {
    if(current&&connectorNavigationOwners.isEmpty())current->explicitDesktopNavigation();
  }
  QString browserMetadataState()const{
    if(!ready||service.state()!=QProcess::NotRunning)return "busy";
    return current?current->metadataState():QStringLiteral("unavailable");
  }
  Window *browserWindow() const { return ready && current && current->canOfferBrowser() ? current : nullptr; }
  Window *passkeyWindow() const { return browserWindow(); }
  std::function<void()> revokeSsh;
  Window *sshWindow() const { return ready && current && current->canOfferSsh() ? current : nullptr; }
  bool hibernateRetire(std::function<void()> exit){
    if(hibernatePending)return true;
    if(!connectorNavigationOwners.isEmpty()||service.state()!=QProcess::NotRunning||!exit)return false;
    hibernatePending=true;hibernateExit=std::move(exit);
    if(current&&!current->hibernateRetire()){hibernatePending=false;hibernateExit={};return false;}
    setEnabled(false);controls();return true;
  }
  void deactivate() { if (current) current->deactivate(); }
#ifdef MYPASS_TEST_HARNESS
  void fixtureCatalog(Catalog next) { apply(std::move(next), false); }
  // Test executable only: native package namespace binds the exact
  // candidate at its production path. All regular CTest uses the build path.
  static void fixtureUseInstalledRegistry(){fixtureInstalledRegistry=true;Window::fixtureUseInstalledCommand();}
  Window *fixtureWindow() const { return current; }
  QByteArray fixtureSlot() const { return slot; }
  bool fixtureReady() const { return ready && service.state() == QProcess::NotRunning; }
  const Catalog &fixtureCatalogState() const { return catalog; }
#endif
  ~VaultShell() override {
    closing = true; service.disconnect(this); deadline.stop();
    if (service.state() != QProcess::NotRunning) { service.kill(); service.waitForFinished(1000); }
    discard();

  }
};
} // namespace mp
