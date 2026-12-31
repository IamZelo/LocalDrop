import logging
import unittest
from unittest.mock import patch

from radio_test_support import load

logging_utils = load("logging_utils")


class TransientNetworkFilterTests(unittest.TestCase):
    def setUp(self):
        self.filter = logging_utils.TransientNetworkFilter()

    def _record(self, name, message, exception=None):
        record = logging.LogRecord(name, logging.ERROR, __file__, 1, message, (),
                                   (type(exception), exception, None) if exception else None)
        return record

    def test_expected_winerror_is_concise_and_rate_limited(self):
        error = OSError("[WinError 1231] The network location cannot be reached")
        first = self._record("zeroconf._utils.net", "Socket failure", error)
        second = self._record("zeroconf._utils.net", "Socket failure", error)
        with patch.object(logging_utils.time, "monotonic", side_effect=[10, 11]), patch.object(
            logging.getLogger(), "isEnabledFor", return_value=False
        ):
            self.assertTrue(self.filter.filter(first))
            self.assertFalse(self.filter.filter(second))
        self.assertEqual(first.getMessage(), "Network adapter transition (WinError 1231); discovery will retry")
        self.assertIsNone(first.exc_info)

    def test_unexpected_socket_error_retains_traceback(self):
        error = OSError("unexpected failure")
        record = self._record("zeroconf", "Socket failure", error)
        with patch.object(logging.getLogger(), "isEnabledFor", return_value=False):
            self.assertTrue(self.filter.filter(record))
        self.assertIs(record.exc_info[1], error)

    def test_debug_keeps_expected_error_traceback(self):
        error = OSError("[WinError 59] Unexpected network error")
        record = self._record("zeroconf", "Socket failure", error)
        with patch.object(logging.getLogger(), "isEnabledFor", return_value=True):
            self.assertTrue(self.filter.filter(record))
        self.assertIs(record.exc_info[1], error)
