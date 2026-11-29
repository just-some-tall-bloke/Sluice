import os as _os
_os.environ.setdefault('SLUICE_EXAMPLE_TOPOLOGY', '1')  # illustrative topology for tests only
import unittest

from sluice.config import InvalidConfiguration, allocate_slot, default_config, validate_config


class SlotRetirementTests(unittest.TestCase):
    def test_retired_connection_mark_cannot_be_assigned_to_a_new_tunnel(self):
        config = default_config()
        config['retired_slots'] = [1, 2, 4]
        self.assertEqual(allocate_slot(validate_config(config)), 3)

    def test_legacy_configuration_migrates_without_losing_retirement_information(self):
        config = default_config()
        del config['retired_slots']
        self.assertEqual(validate_config(config)['retired_slots'], [])
        config['retired_slots'] = [9]
        self.assertEqual(validate_config(config)['retired_slots'], [9])

    def test_invalid_retirement_and_slot_exhaustion_fail_safely(self):
        for retired in ([1,1],[0],[1025],['1'],[True]):
            config=default_config()
            config['retired_slots']=retired
            with self.assertRaises(InvalidConfiguration):
                validate_config(config)
        config=default_config()
        config['retired_slots']=list(range(1,1025))
        with self.assertRaises(InvalidConfiguration):
            allocate_slot(validate_config(config))
