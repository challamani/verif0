# Skill: add a live runtime check

1. Add the check in `pkg/collectors/runtime/runtime.go` (`ZT-RT-NNN`) using `add(...)` with a pillar, standard and, for hard-fail conditions, `cap`.
2. Test with `httptest` servers in `runtime_test.go`: one that triggers it and one that does not.
3. Make `examples/demo-server` fail it in `insecure` mode and pass in `secure` mode.
4. Run `make test && make e2e`.
