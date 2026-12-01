<!-- markdownlint-disable MD013 MD022 MD032 MD056 MD060 -->

# TODO — muc-opcua

**Updated**: 2026-10-04

## Pending

| ID | Item | Notes |
|----|------|-------|
| C-483 | 483 documented CUs need implementation | Audited down from 611 → 128 claimed. 483 lack code. Each needs CU-level implementation, Kconfig symbol, `#ifdef` guard, and backing test. |
| C-11 | 11 deferred CUs | Historical events, structured data, A&C shelving/suppression |
| G-AGGREGATOR | Remove aggregator `#if` guards from C code | `MUC_OPCUA_CU_DATA_ACCESS`, `MUC_OPCUA_CU_EVENTS` etc. still gate shared files. Replace with individual CU guards per Principle VIII. |
| D-ECC | ECC cert subtypes | 6 ECC-specific CertificateType subtypes |
| D-TRUST | TrustList integration | Full TrustList management + CRL parsing |
| D-PUSH | Push certificate model | ServerConfigurationType reverse-direction management |
## Recently Completed

| Commit | Feature | Notes |
|--------|---------|-------|
| 5-step cleanup | Manifest integrity sweep | Per-CU kconfig_symbol, dead code removal, aggregator cleanup, implementation audit, gate audit |
| #302 | CTT Gauntlet compliance | 42/49 failures fixed. 520 OPC CUs claimed (later audited). |
| #360 | CU claiming sweep | 119→568 claimed, 525 OPC CUs tracked |
| S-363-1..7 | Codacy style debt in `scripts/profile_manifest/` | Split `_check_incomplete_item_visibility` into helpers; dropped `kind` arg from `_validate_sparse_true_profile_map`; implicit-booleaness asserts; extracted marker-test helpers. 112/112 tests pass, `validate.py --all` OK. |
| C-2484 | BitFieldMaskDataType node (NodeId 11737) + `MUC_OPCUA_CU_BASE_INFO_BITFIELDMASKDATATYPE` CMake export under the CU 2484 guard | Unblocked: `opcua_ids.h` is hand-maintained, so `MU_NODEID_BITFIELDMASKDATATYPE 11737` was added directly; node added to `base_nodes.c` (sorted slot after 11714) with DataTypes-folder + BaseDataType HasSubtype refs; manifest `opc_cu_2484` claimed; artifacts regenerated; `test_profile_surface` asserts `base_find(11737)`. |
| Constitution v1.0.3 | Principle VIII — CU-Level Kconfig Gating | Every CU gets its own Kconfig symbol, `#ifdef` gating, no invented middlemen |
| C-2481/C-2482 | NormalizedString (12877) + DecimalString (12878) DataType nodes under their CU guards | Symbols renamed `OPC_CU_2481/2482` → `MUC_OPCUA_CU_BASE_INFO_NORMALIZEDSTRING`/`_DECIMALSTRING` (family convention); nodes added in sorted slots after 12874; String HasSubtype + DataTypes-folder refs moved to the CU guards; `test_type_system` asserts nodes + refs. |
| C-2485 | KeyValuePair DataType node (14533) + Default Binary encoding Object (14846) under `MUC_OPCUA_CU_BASE_INFO_KEYVALUEPAIR` | Sorted slot between 12910 and 15017; Structure HasSubtype + DataTypes-folder refs + HasEncoding ref to 14846; `test_profile_surface` asserts both nodes. |
| C-2423 | RationalNumber CU: RationalNumberType (17709) + Numerator/Denominator properties (17712/17713) + RationalNumber DataType (18806) + Default Binary (18815) under `MUC_OPCUA_CU_BASE_INFO_RATIONAL_NUMBER` | Symbol renamed `OPC_CU_2423`; nodes in sorted slots after 17708 and after 18073; BaseObjectType/ObjectTypes-folder/Structure/DataTypes-folder refs; `test_type_system` asserts nodes + refs. |
| C-3214 | Range DataType node (884) + Default Binary encoding Object (886) under `MUC_OPCUA_CU_BASE_INFO_RANGE_DATATYPE` | Sorted slot between 876 and 894; Structure HasSubtype + DataTypes-folder refs + HasEncoding ref to 886; `test_profile_surface` asserts both nodes. |
| C-2536 | ContentFilter DataType node (586) + Default Binary encoding Object (588) under `MUC_OPCUA_CU_BASE_INFO_CONTENTFILTER` | Sorted slot between 346 and 851; Structure HasSubtype + DataTypes-folder refs + HasEncoding ref to 588; `test_profile_surface` asserts both nodes. |
| C-2491 | AssociatedWith ReferenceType node (24137) under `MUC_OPCUA_CU_BASE_INFO_ASSOCIATEDWITH` | Subtype of NonHierarchicalReferences (32) in both node tables (sorted between 24104 and 31770 / 31916); `test_profile_surface` asserts the node. |

## State

| Category | Count |
|----------|-------|
| Claimed (implemented) | 128 |
| Documented (known, not done) | 488 |
| Deferred | 11 |
| Total OPC server CUs tracked | 525 |

## Deferred

| ID | Item | Notes |
|----|------|-------|
| D-ECC | ECC cert subtypes | 6 ECC-specific CertificateType subtypes |
| D-TRUST | TrustList integration | Full TrustList management + CRL parsing |
| D-PUSH | Push certificate model | ServerConfigurationType reverse-direction management |
