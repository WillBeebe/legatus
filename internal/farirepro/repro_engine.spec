generator gen_quorum_k
  kind int_range
  output Int64
  min_int 0
  max_int 6
end

property prop_health_rank_monotone
  forall s: Utf8
  invariant repro_spec_prop_health(s) == true
  max_cases 32
  shrink_max_steps 8
end

property prop_quorum_badge_nonnegative
  forall k: Int64 from gen_quorum_k
  invariant repro_spec_prop_quorum(k) == true
  max_cases 16
  shrink_max_steps 8
end

scenario repro_core_checks
  entry repro_health_rank
  seed 42
  event at 0ms input "reproduced"
  assert valid_v repro_is_valid_verdict("reproduced") == true "verdict validation"
  assert suite_ok repro_spec_check_all() == true "core repro checks pass"
end
