import io
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

host = runpy.run_path('native/open-desktop')
origin = json.loads(Path("native/dev.itsmesamey.mypass.json").read_text())['allowed_origins']
request = host["frame"](b'"open-desktop"')


class Desktop(unittest.TestCase):
    @patch("subprocess.Popen")
    def test_fixed_launch(self, launch):
        out = io.BytesIO()
        self.assertEqual(host["main"](origin, io.BytesIO(request), out), 0)
        self.assertEqual(out.getvalue(),host["frame"](b"true"))
        launch.assert_called_once()
        self.assertEqual(launch.call_args.args, (["/usr/bin/mypass"],))
        self.assertFalse(launch.call_args.kwargs.get("shell"))
        launch.side_effect = FileNotFoundError
        out = io.BytesIO()
        host["main"](origin, io.BytesIO(request), out)
        self.assertEqual(out.getvalue(),host["frame"](b"false"))

    @patch("subprocess.Popen")
    def test_reject(self, launch):
        for args,data in [([],request),(["invalid"],request),(origin+["x"],request),
                          (origin,request[:-1]),(origin,b"\xff"*4),(origin,host["frame"](b'"open-invalid"')),
                          (origin,host["frame"](b'{"path":"/tmp"}'))]:
            out = io.BytesIO()
            self.assertNotEqual(host["main"](args, io.BytesIO(data), out),0)
            self.assertFalse(out.getvalue())
        launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
