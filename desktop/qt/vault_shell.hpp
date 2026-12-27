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
  QComboBox selector;
  QPushButton create{"Create a vault"}, refresh{"Open an existing vault"}, switchVault{"Switch vault"};
  QLabel banner;
  QStackedWidget stack;
  QWidget onboarding;
  // intro reparents this member to onboarding. C++ destroys members in
  // reverse declaration order; destroy the child before its owning parent.
  QLabel welcome;
  QProcess service;
  QTimer deadline;
  QByteArray response, slot;
  Id origin{};
  Catalog catalog;
  Window *current = nullptr;
  bool ready = false, overflow = false, closing = false;
  bool selecting = false, choosing = false;
  static QString title(const QByteArray &name) {
    if (name == "personal") return "Personal vault";
    if (name == "work") return "Work vault";
    return "Vault " + QString::fromLatin1(name.mid(6, 8));
  }
  const VaultChoice *choice(const QByteArray &name) const {
    for (const auto &v : catalog.vaults) if (v.slot == name) return &v;
    return nullptr;
  }
  void controls() {
    const bool change = ready && service.state() == QProcess::NotRunning &&
                        (!current || current->canSwitch());
    selector.setVisible(!catalog.vaults.isEmpty() && (!current || choosing));
    selector.setEnabled(change);
    switchVault.setVisible(current && catalog.vaults.size() > 1 && !choosing);
    switchVault.setEnabled(change);
    create.setText(catalog.vaults.isEmpty() ? "Create a vault" : "Create another vault");
    create.setVisible(!current || current->canSwitch());
    create.setEnabled(change);
    refresh.setEnabled(service.state() == QProcess::NotRunning && (!current || current->canSwitch()));
    refresh.setVisible(!current || current->canSwitch());
  }
  void discard() {
    if (current) {
      stack.removeWidget(current);
      delete current;
      current = nullptr;
    }
    slot.clear(); origin = {}; choosing = false;
    stack.setCurrentWidget(&onboarding);
  }
  void open(const QByteArray &name, Id expected, bool fresh) {
    if (current && !current->canSwitch()) return;
    auto directory = std::make_unique<VaultDir>(name);
    if (directory->inspect() != (fresh ? Presence::Absent : Presence::Existing)) {
      banner.setText("Vault location changed or is unsafe. No vault was opened.");
      return;
    }
    const auto ownedName = name;
    discard();
    slot = ownedName; origin = expected;
    current = new Window(std::move(directory), fresh, expected);
    current->switchState = [this](bool) { controls(); };
    current->authenticatedVault = [this](Id authenticated) {
      if (closing || authenticated == Id{} ||
          (origin != Id{} && origin != authenticated)) return;
      origin = authenticated;
      invoke({"select", QString::fromLatin1(slot), QString::fromLatin1(hexId(origin))}, true);
    };
    stack.addWidget(current);
    stack.setCurrentWidget(current);
    if (auto *password = current->findChild<QLineEdit *>("password"))
      password->setFocus(Qt::OtherFocusReason);
    controls();
  }
  void startCreate() {
    if (!ready || (current && !current->canSwitch())) return;
    QByteArray name = "personal";
    if (!catalog.vaults.isEmpty() || catalog.unavailable ||
        VaultDir(name).inspect() != Presence::Absent)
      name = "vault-" + hexId(token());
    open(name, {}, true);
  }
  void invoke(const QStringList &args, bool selectingNow = false) {
    if (closing || service.state() != QProcess::NotRunning) return;
    selecting = selectingNow;
    response.clear(); overflow = false;
#ifdef MYPASS_TEST_REGISTRY
    service.setProgram(QStringLiteral(MYPASS_TEST_REGISTRY));
#else
    service.setProgram("/usr/lib/mypass/mypassd");
#endif
    service.setArguments(args);
    service.start(QIODevice::ReadOnly);
    deadline.start(3000);
    controls();
  }
  void apply(Catalog next, bool selectedByAuth) {
    catalog = std::move(next);
    ready = true;
    {
      QSignalBlocker block(&selector);
      selector.clear();
      for (const auto &v : catalog.vaults) selector.addItem(title(v.slot), v.slot);
      selector.setPlaceholderText("Choose an existing vault");
      selector.setCurrentIndex(selector.findData(slot.isEmpty() ? catalog.selected : slot));
    }
    if (catalog.unavailable) {
      banner.setText("The remembered vault is unavailable. Choose an existing vault or create a new one explicitly.");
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
    if (!selectedByAuth && !current && !catalog.unavailable && !catalog.selected.isEmpty()) {
      const auto *known = choice(catalog.selected);
      if (known) open(known->slot, known->origin, false);
    }
    welcome.setText(catalog.vaults.isEmpty() ? "Welcome to MyPass\nCreate your encrypted vault to get started."
                                             : "Choose a vault to unlock.");
    controls();
  }
public:
  explicit VaultShell() {
    setWindowTitle("MyPass");
    auto *layout = new QVBoxLayout(this);
    auto *bar = new QHBoxLayout;
    selector.setObjectName("vaultSelector");
    selector.setAccessibleName("Existing vault");
    create.setObjectName("createVault");
    refresh.setObjectName("openExistingVault");
    switchVault.setObjectName("switchVault");
    bar->addWidget(&selector); bar->addWidget(&switchVault); bar->addStretch(); bar->addWidget(&create); bar->addWidget(&refresh);
    layout->addLayout(bar);
    banner.setWordWrap(true); banner.setTextFormat(Qt::PlainText);
    layout->addWidget(&banner);
    auto *intro = new QVBoxLayout(&onboarding);
    welcome.setAlignment(Qt::AlignCenter); welcome.setWordWrap(true);
    auto heading = welcome.font(); heading.setPointSizeF(heading.pointSizeF()*1.4);
    welcome.setFont(heading);
    intro->addStretch(); intro->addWidget(&welcome); intro->addStretch();
    stack.addWidget(&onboarding); layout->addWidget(&stack, 1);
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
        banner.setText(selecting ? "Vault unlocked, but selection could not be remembered."
                                : "Could not verify existing vaults. No vault was created or opened.");
        if (!selecting) ready = false;
      }
      controls();
    });
    connect(&switchVault, &QPushButton::clicked, this, [this] { choosing = true; controls(); });
    connect(&create, &QPushButton::clicked, this, [this] { startCreate(); });
    connect(&refresh, &QPushButton::clicked, this, [this] { invoke({"list"}); });
    connect(&selector, &QComboBox::activated, this, [this](int i) {
      const auto *known = choice(selector.itemData(i).toByteArray());
      if (known && (known->slot != slot || known->origin != origin))
        open(known->slot, known->origin, false);
      QSignalBlocker block(&selector);
      selector.setCurrentIndex(selector.findData(slot));
      choosing = false; controls();
    });
    welcome.setText("Checking for existing vaults…");
    controls();
    invoke({"list"});
  }
  void deactivate() { if (current) current->deactivate(); }
#ifdef MYPASS_TEST_HARNESS
  void fixtureCatalog(Catalog next) { apply(std::move(next), false); }
  Window *fixtureWindow() const { return current; }
  QByteArray fixtureSlot() const { return slot; }
  bool fixtureReady() const { return ready && service.state() == QProcess::NotRunning; }
  const Catalog &fixtureCatalogState() const { return catalog; }
#endif
  ~VaultShell() override {
    closing = true; service.disconnect(this); deadline.stop();
    if (service.state() != QProcess::NotRunning) { service.kill(); service.waitForFinished(1000); }
    discard();
    stack.removeWidget(&onboarding);
  }
};
} // namespace mp
