"""Model tests only; do not display or approve native UAC in automated CI."""
import unittest
from unittest.mock import patch
from portable import windows_uac as uac


class UACBoundaryTests(unittest.TestCase):
    def test_requires_explicit_local_confirmation(self):
        with patch.object(uac, "_native_query") as native:
            self.assertEqual(uac.query_hyperv()["state"], "confirmation_required")
            native.assert_not_called()

    def test_non_windows_never_dispatches(self):
        with patch.object(uac.os, "name", "posix"), patch.object(uac, "_native_query") as native:
            self.assertEqual(uac.query_hyperv(confirmed=True)["state"], "unavailable")
            native.assert_not_called()

    def test_one_dispatch_no_retry(self):
        for state in ("completed", "cancelled", "denied", "outcome_unknown", "already_elevated"):
            with self.subTest(state=state), patch.object(uac.os, "name", "nt"), \
                    patch.object(uac, "_native_query", return_value=uac._result(state)) as native:
                result = uac.query_hyperv(confirmed=True)
                self.assertEqual(result["state"], state)
                self.assertEqual(result["ok"], state == "completed")
                native.assert_called_once_with()

    def test_native_error_distinctions(self):
        self.assertEqual(uac._launch_failure(1223)["state"], "cancelled")
        self.assertEqual(uac._launch_failure(5)["state"], "denied")
        self.assertEqual(uac._launch_failure(1459)["state"], "unavailable")
        self.assertEqual(uac._launch_failure(2)["state"], "launch_failed")

    def test_exit_and_uncertain_completion(self):
        self.assertEqual(uac._process_result(0, 0)["state"], "completed")
        self.assertEqual(uac._process_result(0, 87)["state"], "operation_failed")
        self.assertFalse(uac._process_result(258)["retry_safe"])
        self.assertEqual(uac._process_result(0)["state"], "outcome_unknown")

    def test_only_fixed_read_only_dism_arguments(self):
        self.assertEqual(uac.DISM_ARGS,
            "/Online /Get-FeatureInfo /FeatureName:Microsoft-Hyper-V-All /English")
        with self.assertRaises(TypeError):
            uac.query_hyperv(confirmed=True, command="arbitrary")
