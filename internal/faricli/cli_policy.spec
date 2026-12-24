property prop_cli_format_exact
  forall s: Utf8
  invariant legatus_cli_spec_prop_format(s) == true
  max_cases 16
  shrink_max_steps 8
end

scenario legatus_cli_policy_checks
  entry legatus_cli_spec_prop_format
  seed 42
  event at 0ms input "json"
  assert suite_ok legatus_cli_spec_check_all() == true "core legatus cli checks pass"
end
