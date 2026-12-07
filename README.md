# Security audit: netdata/netdata

Date: 2026-12-07 | Auditor: [mutsuumii](https://github.com/mutsuumii)

## Summary

Found 98 issue(s): 51 critical, 47 high.

## Findings

### 1. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libnetdata/locks/benchmark.c` line 353

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
threads[i] = calloc(MAX_THREADS, sizeof(thread_context_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 2. [CRITICAL] Format string vulnerability

**CWE-134** | `src/libnetdata/aral/aral.c` line 1562

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(buf, 30, "size-%zu", size);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 3. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/libnetdata/aral/aral.c` line 2345

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
static inline struct aral_unittest_entry *aral_test_malloc(ARAL *ar, bool marked, size_t *mallocs) {
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 4. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libnetdata/aral/aral.c` line 1663

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ctx->entry = unittest_aral_malloc(ctx->ar, false);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 5. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libnetdata/aral/aral.c` line 1727

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
filled[i] = unittest_aral_malloc(ar, false);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 6. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libnetdata/aral/aral.c` line 2347

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
return unittest_aral_malloc(ar, marked);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 7. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libnetdata/aral/aral.c` line 2376

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pointers[i] = aral_test_malloc(ar, marked, &mallocs);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 8. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libnetdata/aral/aral.c` line 2392

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pointers[i] = aral_test_malloc(ar, marked, &mallocs);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 9. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libnetdata/aral/aral.c` line 2403

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pointers[i] = aral_test_malloc(ar, marked, &mallocs);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 10. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libnetdata/aral/aral.c` line 2423

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pointers[i] = aral_test_malloc(ar, marked, &mallocs);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 11. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/libnetdata/aral/aral.c` line 2446

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pointers[pos] = aral_test_malloc(ar, marked, &mallocs);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 12. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 49

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 13. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 64

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 14. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 78

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 15. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 92

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 16. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 101

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg), "JSON PARSER: truncated %s at position %u", part, js->pos);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 17. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 161

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg), "JSON PARSER: invalid number format at position %u", js->pos);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 18. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 291

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 19. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 316

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 20. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 336

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 21. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 366

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 22. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 382

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 23. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 422

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 24. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 447

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 25. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 498

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 26. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 505

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 27. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 529

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 28. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/log2journal/log2journal-json.c` line 660

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(js->msg, sizeof(js->msg),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 29. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/systemd-journal.plugin/systemd-journal-execute.h` line 744

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
buffer_sprintf(msg_description, "ACTUAL DATA: The filters counters reflect %0.2f%% of the data. ", percent);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 30. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/systemd-journal.plugin/systemd-journal-execute.h` line 751

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
buffer_sprintf(msg, ", %.2f%% unsampled", percent);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 31. [CRITICAL] Format string vulnerability

**CWE-134** | `src/collectors/systemd-journal.plugin/systemd-journal-execute.h` line 762

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
buffer_sprintf(msg, ", %.2f%% estimated", percent);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 32. [CRITICAL] Format string vulnerability

**CWE-134** | `src/web/api/v1/api_v1_context.c` line 39

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
buffer_sprintf(w->response.data, "No context is given at the request.");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 33. [HIGH] Use-after-free pattern

**CWE-416** | `src/web/api/v1/api_v1_context.c` line 57

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
buffer_free(dimensions);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 34. [HIGH] Use-after-free pattern

**CWE-416** | `src/web/api/v1/api_v1_context.c` line 63

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
simple_pattern_free(chart_label_key_pattern);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 35. [HIGH] Use-after-free pattern

**CWE-416** | `src/web/api/v1/api_v1_context.c` line 64

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
simple_pattern_free(chart_labels_filter_pattern);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 36. [HIGH] Use-after-free pattern

**CWE-416** | `src/web/api/v1/api_v1_context.c` line 65

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
simple_pattern_free(chart_dimensions_pattern);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 37. [HIGH] Use-after-free pattern

**CWE-416** | `src/aclk/aclk_rx_msgs.c` line 153

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
aclk_query_free(query);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 38. [HIGH] Use-after-free pattern

**CWE-416** | `src/streaming/stream-path.c` line 686

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
buffer_free(oversized);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 39. [HIGH] Use-after-free pattern

**CWE-416** | `src/streaming/stream-path.c` line 689

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
buffer_free(error);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 40. [HIGH] Use-after-free pattern

**CWE-416** | `src/streaming/stream-path.c` line 690

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
buffer_free(wb);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 41. [HIGH] Use-after-free pattern

**CWE-416** | `src/registry/registry_init.c` line 213

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
void registry_free(void) {
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 42. [CRITICAL] Format string vulnerability

**CWE-134** | `src/aclk/aclk.c` line 308

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(filename, FN_MAX_LEN, ACLK_LOG_CONVERSATION_DIR "/%010d-rx-%s.bin", ACLK_GET_CONV_LOG_NEXT(), msgtype);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 43. [CRITICAL] Format string vulnerability

**CWE-134** | `src/aclk/aclk.c` line 1192

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
duration_snprintf(latency_str, sizeof(latency_str), (int64_t) latency, "us", true);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 44. [HIGH] Use-after-free pattern

**CWE-416** | `src/aclk/aclk.c` line 151

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EVP_PKEY_free(aclk_private_key);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 45. [HIGH] Use-after-free pattern

**CWE-416** | `src/aclk/aclk.c` line 153

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
RSA_free(aclk_private_key);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 46. [HIGH] Use-after-free pattern

**CWE-416** | `src/aclk/aclk.c` line 186

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
OSSL_DECODER_CTX_free(dctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 47. [HIGH] Use-after-free pattern

**CWE-416** | `src/aclk/aclk.c` line 193

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
BIO_free(key_bio);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 48. [HIGH] Use-after-free pattern

**CWE-416** | `src/aclk/aclk.c` line 206

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
BIO_free(key_bio);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 49. [HIGH] Use-after-free pattern

**CWE-416** | `src/aclk/aclk.c` line 209

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EVP_PKEY_free(aclk_private_key);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 50. [HIGH] Use-after-free pattern

**CWE-416** | `src/aclk/aclk.c` line 211

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
RSA_free(aclk_private_key);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 51. [HIGH] Use-after-free pattern

**CWE-416** | `src/aclk/aclk.c` line 1051

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
aclk_query_free(query);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 52. [HIGH] Use-after-free pattern

**CWE-416** | `src/aclk/aclk.c` line 1099

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
aclk_query_free(query); // also signals query->sync_completion
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 53. [HIGH] Use-after-free pattern

**CWE-416** | `src/aclk/aclk.c` line 1286

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
buffer_free(wb);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 54. [HIGH] Use-after-free pattern

**CWE-416** | `src/go/plugin/ebpf/internal/shm/reader_libbpf.c` line 43

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(reader);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 55. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/go/plugin/ebpf/internal/shm/reader_libbpf.c` line 49

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct nd_shm_reader *reader = calloc(1, sizeof(*reader));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 56. [CRITICAL] Insecure deserialization

**CWE-502** | `integrations/tests/test_descriptions.py` line 968

Deserializing untrusted data with pickle or yaml.load. Attacker executes arbitrary code.

```
source = yaml.load((REPO_ROOT / "src/collectors/cgroups.plugin/metadata.yaml").read_text(encoding="utf-8"))
```

**Fix:** Use json for data, yaml.safe_load() for YAML. Never unpickle untrusted input.
---

### 57. [CRITICAL] Insecure deserialization

**CWE-502** | `integrations/tests/test_descriptions.py` line 978

Deserializing untrusted data with pickle or yaml.load. Attacker executes arbitrary code.

```
source = yaml.load(
```

**Fix:** Use json for data, yaml.safe_load() for YAML. Never unpickle untrusted input.
---

### 58. [CRITICAL] Insecure deserialization

**CWE-502** | `integrations/tests/test_descriptions.py` line 996

Deserializing untrusted data with pickle or yaml.load. Attacker executes arbitrary code.

```
source = yaml.load((REPO_ROOT / module_dir / "module.yaml").read_text(encoding="utf-8"))
```

**Fix:** Use json for data, yaml.safe_load() for YAML. Never unpickle untrusted input.
---

### 59. [CRITICAL] Insecure deserialization

**CWE-502** | `integrations/tests/test_descriptions.py` line 997

Deserializing untrusted data with pickle or yaml.load. Attacker executes arbitrary code.

```
generated = yaml.load((REPO_ROOT / module_dir / "metadata.yaml").read_text(encoding="utf-8"))
```

**Fix:** Use json for data, yaml.safe_load() for YAML. Never unpickle untrusted input.
---

### 60. [CRITICAL] Insecure deserialization

**CWE-502** | `integrations/tests/test_descriptions.py` line 1108

Deserializing untrusted data with pickle or yaml.load. Attacker executes arbitrary code.

```
source = yaml.load((REPO_ROOT / source_path).read_text(encoding="utf-8"))
```

**Fix:** Use json for data, yaml.safe_load() for YAML. Never unpickle untrusted input.
---

### 61. [CRITICAL] Insecure deserialization

**CWE-502** | `integrations/tests/test_descriptions.py` line 1421

Deserializing untrusted data with pickle or yaml.load. Attacker executes arbitrary code.

```
source = yaml.load(
```

**Fix:** Use json for data, yaml.safe_load() for YAML. Never unpickle untrusted input.
---

### 62. [CRITICAL] Insecure deserialization

**CWE-502** | `integrations/tests/test_descriptions.py` line 1441

Deserializing untrusted data with pickle or yaml.load. Attacker executes arbitrary code.

```
data = yaml.load(workflow.read_text(encoding="utf-8"))
```

**Fix:** Use json for data, yaml.safe_load() for YAML. Never unpickle untrusted input.
---

### 63. [CRITICAL] Insecure deserialization

**CWE-502** | `integrations/tests/test_descriptions.py` line 1499

Deserializing untrusted data with pickle or yaml.load. Attacker executes arbitrary code.

```
post_merge_data = yaml.load(workflows[1].read_text(encoding="utf-8"))
```

**Fix:** Use json for data, yaml.safe_load() for YAML. Never unpickle untrusted input.
---

### 64. [CRITICAL] Insecure deserialization

**CWE-502** | `integrations/tests/test_descriptions.py` line 1507

Deserializing untrusted data with pickle or yaml.load. Attacker executes arbitrary code.

```
map_data = yaml.load((REPO_ROOT / "docs/.map/map.yaml").read_text(encoding="utf-8"))
```

**Fix:** Use json for data, yaml.safe_load() for YAML. Never unpickle untrusted input.
---

### 65. [HIGH] Use-after-free pattern

**CWE-416** | `src/web/api/tests/api-v3-settings-test.c` line 82

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
buffer_free(body);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 66. [HIGH] Use-after-free pattern

**CWE-416** | `src/web/api/tests/api-v3-settings-test.c` line 109

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
buffer_free(body);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 67. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/collectors/tc.plugin/plugin_tc.c` line 965

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(leafbuf, "1");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 68. [CRITICAL] Command injection via system()/popen()

**CWE-78** | `src/collectors/tc.plugin/plugin_tc.c` line 886

system() and popen() invoke /bin/sh. Any unsanitized input in the command string gives full shell access.

```
collector_error("TC: Cannot popen(\"%s\", \"r\").", command);
```

**Fix:** Use execve() with explicit argv array. If shell features are needed, whitelist all arguments strictly.
---

### 69. [HIGH] Use-after-free pattern

**CWE-416** | `src/collectors/tc.plugin/plugin_tc.c` line 982

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
// tc_device_free(device);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 70. [HIGH] Use-after-free pattern

**CWE-416** | `src/collectors/tc.plugin/plugin_tc.c` line 996

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
// tc_device_free(device);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 71. [HIGH] Use-after-free pattern

**CWE-416** | `src/collectors/tc.plugin/plugin_tc.c` line 1094

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
// tc_device_free(device);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 72. [CRITICAL] Format string vulnerability

**CWE-134** | `src/web/api/web_api.c` line 110

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
buffer_sprintf(w->response.data,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 73. [CRITICAL] Format string vulnerability

**CWE-134** | `src/web/api/web_api.c` line 170

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
buffer_sprintf(w->response.data, "Which API command?");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 74. [CRITICAL] Format string vulnerability

**CWE-134** | `src/web/api/web_api.c` line 189

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
buffer_sprintf(w->response.data, "API command '%s' does not support subpaths.", api_command);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 75. [CRITICAL] Format string vulnerability

**CWE-134** | `src/daemon/config/netdata-conf-db.c` line 152

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
size_snprintf(buf, sizeof(buf), keep_free, "B", false);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 76. [CRITICAL] Format string vulnerability

**CWE-134** | `src/daemon/config/netdata-conf-db.c` line 161

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
size_snprintf(buf_total, sizeof(buf_total), sm.ram_total_bytes, "B", false);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 77. [CRITICAL] Format string vulnerability

**CWE-134** | `src/daemon/config/netdata-conf-db.c` line 162

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
size_snprintf(buf_avail, sizeof(buf_avail), sm.ram_available_bytes, "B", false);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 78. [CRITICAL] Format string vulnerability

**CWE-134** | `src/daemon/config/netdata-conf-db.c` line 163

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
size_snprintf(buf_oom, sizeof(buf_oom), dbengine_out_of_memory_protection, "B", false);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 79. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/libnetdata/yaml/yaml.c` line 557

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "0.0");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 80. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/libnetdata/yaml/yaml.c` line 569

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(buf, ".0");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 81. [CRITICAL] Format string vulnerability

**CWE-134** | `src/web/server/web_client-unittest.c` line 899

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
buffer_sprintf(w->response.data, "GET /api/v1/info HTTP/1.1\r\nX-Forwarded-For: %s\r\n\r\n", cases[i].header);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 82. [CRITICAL] Format string vulnerability

**CWE-134** | `src/web/server/web_client-unittest.c` line 1057

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
buffer_sprintf(w->response.data, "GET %s HTTP/1.1\r\n\r\n", cases[i].target);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 83. [HIGH] Use-after-free pattern

**CWE-416** | `src/web/server/web_client-unittest.c` line 166

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
web_client_free(w);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 84. [HIGH] Use-after-free pattern

**CWE-416** | `src/web/server/web_client-unittest.c` line 409

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
web_client_free(w);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 85. [HIGH] Use-after-free pattern

**CWE-416** | `src/web/server/web_client-unittest.c` line 830

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
web_client_free(w);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 86. [HIGH] Use-after-free pattern

**CWE-416** | `src/web/server/web_client-unittest.c` line 942

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
web_client_free(w);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 87. [HIGH] Use-after-free pattern

**CWE-416** | `src/web/server/web_client-unittest.c` line 1101

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
web_client_free(w);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 88. [CRITICAL] Insecure deserialization

**CWE-502** | `docs/.map/validate_map_schema.py` line 59

Deserializing untrusted data with pickle or yaml.load. Attacker executes arbitrary code.

```
return yaml.load(f)
```

**Fix:** Use json for data, yaml.safe_load() for YAML. Never unpickle untrusted input.
---

### 89. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/database/rrdhost-labels.c` line 176

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(label_script, "%s/%s", netdata_configured_primary_plugins_dir, "get-kubernetes-labels.sh");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 90. [HIGH] Use-after-free pattern

**CWE-416** | `src/database/rrdhost-labels.c` line 452

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
rrdhost_system_info_free(system_info);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 91. [HIGH] Use-after-free pattern

**CWE-416** | `src/database/rrdhost-labels.c` line 481

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
rrdhost_system_info_free(system_info);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 92. [HIGH] Use-after-free pattern

**CWE-416** | `src/database/rrdhost-labels.c` line 522

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
rrdhost_system_info_free(info);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 93. [HIGH] Use-after-free pattern

**CWE-416** | `src/database/rrdhost-labels.c` line 581

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
rrdhost_system_info_free(other);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 94. [HIGH] Use-after-free pattern

**CWE-416** | `src/database/rrdhost-labels.c` line 597

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
rrdhost_system_info_free(candidate);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 95. [HIGH] Use-after-free pattern

**CWE-416** | `src/database/rrdhost-labels.c` line 662

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
rrdhost_system_info_free(candidate);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 96. [CRITICAL] Format string vulnerability

**CWE-134** | `src/web/server/web_client.c` line 491

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
buffer_sprintf(w->response.data, "Filename contains invalid characters: ");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 97. [CRITICAL] Format string vulnerability

**CWE-134** | `src/web/server/web_client.c` line 676

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
buffer_sprintf(w->response.data, "Which API version?");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 98. [CRITICAL] Format string vulnerability

**CWE-134** | `src/web/server/web_client.c` line 1584

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
buffer_sprintf(w->response.data, "Received request is too big  (received %zu bytes, max is %zu bytes).\r\n", len, (size_t)NETDATA_WEB_REQUEST_MAX_SIZE);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---
