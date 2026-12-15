# Skill: build and verify locally

```bash
make build
bin/zt-verify scan examples/vulnerable-app          # findings, exit 1
bin/zt-verify scan examples/secure-app              # clean, exit 0
go run ./examples/demo-server -mode insecure &      # http://127.0.0.1:8080
bin/zt-verify score --target http://127.0.0.1:8080 --protected /admin   # Traditional (capped 39)
go run ./examples/demo-server -mode secure -addr 127.0.0.1:8443 &
bin/zt-verify score --target https://127.0.0.1:8443 --protected /admin --insecure
bin/zt-verify probe --insecure --target https://127.0.0.1:8443 --path '/orders/{id}' --token-a token-a --token-b token-b --resource-b 2
make e2e                                            # automated version of the above
```

## Node, device, identity, combined
```bash
make build
cp -r examples/node-weak /tmp/n && chmod 640 /tmp/n/etc/shadow
bin/zt-verify host --root /tmp/n
bin/zt-verify device --report examples/device/risky.json
bin/zt-verify assess --host-root /tmp/n --device-report examples/device/risky.json examples/vulnerable-app
```
`identity` can target the demo server (`bin/demo -mode insecure`) at `http://127.0.0.1:8080`.
