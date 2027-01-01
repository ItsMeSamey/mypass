"""Source-set checks only. No Android runtime or live credentials needed."""
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
ANDROID = "{http://schemas.android.com/apk/res/android}"


class ProviderManifestTest(unittest.TestCase):
    def test_only_system_bound_autofill_and_private_approval(self):
        manifests = list((ROOT / "app/src").rglob("AndroidManifest.xml"))
        services = [tag for path in manifests for tag in ET.parse(path).findall(".//service")]
        self.assertCountEqual([tag.get(ANDROID+"name") for tag in services],
                              [".MyPassAutofillService", ".DuplicateProvider"])
        service, = [tag for tag in services if tag.get(ANDROID+"name") == ".MyPassAutofillService"]
        review, = [tag for tag in services if tag.get(ANDROID+"name") == ".DuplicateProvider"]
        action, = review.findall("intent-filter/action")
        self.assertEqual(action.get(ANDROID+"name"), "app.smallthingz.mcp.android.BIND_PROVIDER_V1")
        policy, = review.findall("meta-data")
        self.assertEqual(policy.get(ANDROID+"name"), "app.smallthingz.mcp.android.v1.ACCESS_CONTROL_VERSION")
        self.assertEqual(policy.get(ANDROID+"value"), "2")
        self.assertEqual(service.get(ANDROID+"name"), ".MyPassAutofillService")
        self.assertEqual(service.get(ANDROID+"permission"), "android.permission.BIND_AUTOFILL_SERVICE")
        self.assertEqual(service.get(ANDROID+"exported"), "true")
        action, = service.findall("intent-filter/action")
        self.assertEqual(action.get(ANDROID+"name"), "android.service.autofill.AutofillService")
        self.assertEqual(service.find("meta-data").get(ANDROID+"resource"), "@xml/mypass_autofill")
        approval, = [tag for path in manifests for tag in ET.parse(path).findall(".//activity")
                     if tag.get(ANDROID+"name") == ".FillApproval"]
        self.assertEqual(approval.get(ANDROID+"exported"), "false")
        self.assertFalse(approval.findall("intent-filter"))

    def test_passkey_provider_is_system_bound_and_approval_private(self):
        main = ROOT / "passkeys/src/main"
        manifest = ET.parse(main / "AndroidManifest.xml")
        chrome, = manifest.findall("./queries/package")
        self.assertEqual(chrome.get(ANDROID+"name"), "com.android.chrome")
        service, = manifest.findall("./application/service")
        self.assertEqual(service.get(ANDROID+"name"), ".NativePasskeys")
        self.assertEqual(service.get(ANDROID+"permission"), "android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE")
        self.assertEqual(service.get(ANDROID+"exported"), "true")
        action, = service.findall("intent-filter/action")
        self.assertEqual(action.get(ANDROID+"name"), "android.service.credentials.CredentialProviderService")
        metadata, = service.findall("meta-data")
        self.assertEqual(metadata.get(ANDROID+"name"), "android.credentials.provider")
        self.assertEqual(metadata.get(ANDROID+"resource"), "@xml/native_passkeys")
        capability, = ET.parse(main / "res/xml/native_passkeys.xml").findall("./capabilities/capability")
        self.assertEqual(capability.get("name"), "androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL")
        approval, = manifest.findall("./application/activity")
        self.assertEqual(approval.get(ANDROID+"name"), ".PasskeyApproval")
        self.assertEqual(approval.get(ANDROID+"exported"), "false")
        self.assertFalse(approval.findall("intent-filter"))
        self.assertIsNone(approval.get(ANDROID+"theme"))

    def test_sync_stays_in_its_variant(self):
        for variant, suffix in (("debug", ".syncqa"), ("release", "")):
            manifests = [ET.parse(ROOT / "app/src" / source / "AndroidManifest.xml")
                         for source in ("main", variant)]
            def centeral_names(path):
                return [value for doc in manifests for tag in doc.findall(path)
                        if (value := tag.get(ANDROID + "name", "")).startswith("app.itsmesamey.mysync")]
            peer = "app.itsmesamey.mysync" + suffix
            self.assertEqual(centeral_names("./queries/package"), [peer])
            self.assertEqual(centeral_names("./uses-permission"), [peer + ".permission.SYNC"])
            receivers = {tag.get(ANDROID+"name"): tag for doc in manifests for tag in doc.findall("./application/receiver")}
            control = receivers.pop(".ProbeControl")
            self.assertEqual(control.get(ANDROID+"permission"), "android.permission.DUMP")
            self.assertEqual(control.get(ANDROID+"process"), ":probe")
            expected = {"dev.mypass.PasswordsChanged": "PASSWORDS_CHANGED"}
            if variant == "release":
                expected["dev.mypass.ResourceChanged"] = "RESOURCE_CHANGED"
            self.assertEqual(receivers.keys(), expected.keys())
            for name, event in expected.items():
                receiver = receivers[name]
                self.assertEqual(receiver.attrib[ANDROID+"permission"], peer+".permission.SYNC")
                self.assertEqual(receiver.attrib[ANDROID+"exported"], "true")
                action, = receiver.findall("intent-filter/action")
                self.assertEqual(action.get(ANDROID+"name"), f"{peer}.{event}" if event == "PASSWORDS_CHANGED" else "com.smallthingz.centeral.RESOURCE_CHANGED")

    def test_reference_requires_system_and_is_disabled(self):
        expected = {
            "dev.mypass.MyPassAutofillService": ("BIND_AUTOFILL_SERVICE", "autofill-service"),
            "dev.mypass.MyPassCredentialService": ("BIND_CREDENTIAL_PROVIDER_SERVICE", "credential-provider")
        }
        services = ET.parse(ROOT / "providers.xml").findall("./application/service")
        self.assertEqual(len(services), len(expected))
        for service in services:
            permission, tag = expected.pop(service.attrib[ANDROID + "name"])
            self.assertEqual(service.get(ANDROID + "enabled"), "false")
            self.assertEqual(service.get(ANDROID + "permission"), "android.permission." + permission)
            resource = service.find("meta-data").attrib[ANDROID + "resource"]
            self.assertTrue(resource.startswith("@xml/"))
            xml = ROOT / "app/src/main/res" / (resource[1:] + ".xml")
            self.assertEqual(ET.parse(xml).getroot().tag, tag)


if __name__ == "__main__":
    unittest.main()
