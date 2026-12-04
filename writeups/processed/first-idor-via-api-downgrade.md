---
id: first-idor-via-api-downgrade
slug: first-idor-via-api-downgrade
title: How I Discovered My First IDOR via API Downgrade
source: https://medium.com/@tanjimul_islam/how-i-discovered-my-first-idor-via-api-downgrade-aabf7e300772
vuln_class: idor
author: Md Tanjimul Islam Sifat
published: 2026-06-16
date: 2026-06-16
entry_point: GET /api/v1/users/{id} (downgraded from POST /api/v2/users/{id})
precondition: Knowledge of a target user's numeric ID (observable from public media/CDN asset URLs) and reachability to the legacy /api/v1/ endpoint
trust_boundary: Object-level authorization and authentication boundary on user profile read endpoint
bypass: Downgrading API version from v2 to v1 bypassed response encryption and changing HTTP method from POST to GET exposed unauthenticated/unauthorized user profile data
proof_method: Replayed/adapted user profile request from /api/v2/users/{id} to GET /api/v1/users/{victim_id} and verified plaintext JSON response containing non-public user attributes
fp_trap: Assuming v2 response encryption means v1 is also encrypted, assuming POST 403/401 means GET is equally protected, or reporting an out-of-scope API subdomain without checking the program scope table
chain_opportunity: Mass enumeration of sequential user IDs to harvest non-public profile attributes or chain with account/privilege workflows
tags: idor, api, api-versioning, http-method, broken-access-control
processed: true
raw_file: first-idor-via-api-downgrade.md
---

# Summary
While inspecting profile requests on an API host, downgrading `/api/v2/users/{id}` to `/api/v1/users/{id}` returned unencrypted JSON instead of encrypted payloads, and switching from `POST` to `GET` exposed non-public user profile fields without enforcing object-level authorization or authentication on the `GET` path.

# Validation
Captured a profile update request on `/api/v2/users/{id}` (which returned an encrypted JSON payload), changed the path to `/api/v1/users/{id}` to observe plaintext JSON, obtained another user's numeric ID from a public CDN image URL, confirmed `POST /api/v1/users/{victim_id}` returned `403 Forbidden`, and then tested `GET /api/v1/users/{victim_id}` to verify exposure of non-public attributes.

# Impact
An attacker with a target's sequential or known user ID can retrieve non-public profile attributes (such as date of birth, gender, location, work/education details, and account flags) that are not displayed in the standard UI, and potentially enumerate user IDs at scale if rate limits or authorization checks are missing.

Lesson: Legacy API versions (/api/v1/) may omit security controls present in newer versions (/api/v2/), such as response encryption or strict access middleware.
Lesson: Authorization checks on write methods like POST do not guarantee protection on GET or other HTTP methods for the same object ID.
Lesson: Publicly visible media or CDN URLs often leak sequential or internal numeric object IDs useful for IDOR testing.
Lesson: Always verify exact subdomain and asset inclusion in the program scope table before deep-testing API hosts, as related subdomains may be out of scope.
