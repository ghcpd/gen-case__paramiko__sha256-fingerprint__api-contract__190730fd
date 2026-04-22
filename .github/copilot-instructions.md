# Workflow

The environment variable `DEPS_IMAGE` contains the Docker image with all dependencies pre-installed.
**All project code and tests MUST run inside this container:**

```bash
docker run --rm -v "$(pwd):/repo" -w /repo "$DEPS_IMAGE" python3 -m pytest tests/test_client.py::PasswordPassphraseTests::test_passphrase_kwarg_used_for_key_passphrase tests/test_client.py::PasswordPassphraseTests::test_password_kwarg_used_for_passphrase_when_no_passphrase_kwarg_given tests/test_client.py::SSHClientTest::test_certs_allowed_as_key_filename_values tests/test_client.py::SSHClientTest::test_certs_implicitly_loaded_alongside_key_filename_keys tests/test_client.py::SSHClientTest::test_client_ecdsa tests/test_client.py::SSHClientTest::test_client_ed25519 tests/test_client.py::SSHClientTest::test_client_rsa tests/test_client.py::SSHClientTest::test_multiple_key_files tests/test_client.py::SSHClientTest::test_newer_openssh_uses_rsa_sha2_for_certs_not_ssh_rsa tests/test_client.py::SSHClientTest::test_old_openssh_needs_ssh_rsa_for_certs_not_rsa_sha2 tests/test_hostkeys.py::HostKeysTabsTest::test_add tests/test_hostkeys.py::HostKeysTabsTest::test_dict tests/test_hostkeys.py::HostKeysTabsTest::test_dict_set tests/test_hostkeys.py::HostKeysTabsTest::test_load tests/test_hostkeys.py::HostKeysTest::test_add tests/test_hostkeys.py::HostKeysTest::test_dict tests/test_hostkeys.py::HostKeysTest::test_dict_set tests/test_hostkeys.py::HostKeysTest::test_load tests/test_pkey.py::KeyTest::test_load_ecdsa_256 tests/test_pkey.py::KeyTest::test_load_ecdsa_384 tests/test_pkey.py::KeyTest::test_load_ecdsa_521 tests/test_pkey.py::KeyTest::test_load_ecdsa_password_256 tests/test_pkey.py::KeyTest::test_load_ecdsa_password_384 tests/test_pkey.py::KeyTest::test_load_ecdsa_password_521 tests/test_pkey.py::KeyTest::test_load_openssh_format_EC_key tests/test_pkey.py::KeyTest::test_load_openssh_format_RSA_key tests/test_pkey.py::KeyTest::test_load_rsa tests/test_pkey.py::KeyTest::test_load_rsa_password tests/test_util.py::UtilTest::test_host_keys -xvs
```

Do NOT `pip install` on the host — the container already has everything.
Make sure all tests passed after making changes.
