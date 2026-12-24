generator gen_counts
  kind int_range
  output Int64
  min_int 0
  max_int 5
end

property prop_plural_word_exact
  forall n: Int64 from gen_counts
  invariant ingest_spec_prop_plural(n) == true
  max_cases 16
  shrink_max_steps 8
end

scenario ingest_core_checks
  entry ingest_is_reserved_envelope_key
  seed 42
  event at 0ms input "schema"
  assert reserved_ok ingest_is_reserved_envelope_key("schema") == true "reserved key check"
  assert suite_ok ingest_spec_check_all() == true "core ingest checks pass"
end
