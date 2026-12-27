-- SHOW CREATE TABLE of every table the server of 9a7b17a (and 16893f6) made on
-- MariaDB 10.11. That of 06c2adf had the same without vault_team_log_copy, the
-- first public release (6692bf3) also without ai_anchors and key_vouchers.
-- tests/schema_double.py reads it.
CREATE TABLE `ai_anchors` (
  `anchor_key` char(64) NOT NULL,
  `user_id` varchar(26) NOT NULL,
  `epoch` bigint(20) NOT NULL,
  `mac` char(64) NOT NULL,
  `updated_at` bigint(20) NOT NULL,
  PRIMARY KEY (`anchor_key`),
  KEY `idx_ai_anchors_user` (`user_id`),
  CONSTRAINT `ai_anchors_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `ai_policies` (
  `user_id` varchar(26) NOT NULL,
  `enabled` tinyint(1) NOT NULL,
  `epoch` bigint(20) NOT NULL,
  `signature` binary(64) NOT NULL,
  `updated_at` bigint(20) NOT NULL,
  PRIMARY KEY (`user_id`),
  CONSTRAINT `ai_policies_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `auth_challenge_limits` (
  `user_id` varchar(26) NOT NULL,
  `window_started_at` bigint(20) NOT NULL,
  `issue_count` int(11) NOT NULL DEFAULT 0,
  PRIMARY KEY (`user_id`),
  CONSTRAINT `auth_challenge_limits_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `collected_objects` (
  `id` varchar(26) NOT NULL,
  `version` int(11) NOT NULL,
  `payload_hash` varchar(64) NOT NULL,
  `commit_seq` bigint(20) DEFAULT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `commit_counter` (
  `id` int(11) NOT NULL DEFAULT 1,
  `next_seq` bigint(20) NOT NULL DEFAULT 1,
  `gc_floor_seq` bigint(20) NOT NULL DEFAULT 0,
  `gc_clock_ms` bigint(20) NOT NULL DEFAULT 0,
  `gc_clock_wall_ms` bigint(20) NOT NULL DEFAULT 0,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `commit_log` (
  `last_seq` bigint(20) NOT NULL,
  `first_seq` bigint(20) NOT NULL,
  `token` char(32) NOT NULL,
  PRIMARY KEY (`last_seq`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `invitation_tokens` (
  `token_hash` varchar(64) NOT NULL,
  `created_by` varchar(26) NOT NULL,
  `created_at` bigint(20) NOT NULL,
  `expires_at` bigint(20) NOT NULL,
  `is_used` tinyint(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (`token_hash`),
  KEY `created_by` (`created_by`),
  CONSTRAINT `invitation_tokens_ibfk_1` FOREIGN KEY (`created_by`) REFERENCES `users` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `key_vouchers` (
  `id` varchar(26) NOT NULL,
  `user_id` varchar(26) NOT NULL,
  `signing_pk` binary(32) NOT NULL,
  `entries` longtext NOT NULL,
  `signature` binary(64) NOT NULL,
  `created_at` bigint(20) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_kv_list` (`user_id`,`signing_pk`,`signature`),
  KEY `idx_kv_user_key` (`user_id`,`signing_pk`),
  CONSTRAINT `key_vouchers_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `org_recovery_blobs` (
  `id` int(11) NOT NULL DEFAULT 1,
  `wrapped_kek` longblob NOT NULL,
  `recovery_signing_pk` binary(32) NOT NULL,
  `threshold` int(11) NOT NULL DEFAULT 3,
  `total_shares` int(11) NOT NULL DEFAULT 5,
  `created_by` varchar(26) NOT NULL,
  `created_at` bigint(20) NOT NULL,
  `key_epoch` bigint(20) DEFAULT NULL,
  `log_seq` bigint(20) DEFAULT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `org_recovery_rate_limits` (
  `ip_hmac` varchar(64) NOT NULL,
  `window_started_at` bigint(20) NOT NULL,
  `attempt_count` int(11) NOT NULL DEFAULT 0,
  PRIMARY KEY (`ip_hmac`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `provisioning_tokens` (
  `token_hash` varchar(64) NOT NULL,
  `user_id` varchar(26) NOT NULL,
  `created_at` bigint(20) NOT NULL,
  `expires_at` bigint(20) NOT NULL,
  `is_used` tinyint(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (`token_hash`),
  KEY `idx_prov_user` (`user_id`),
  CONSTRAINT `provisioning_tokens_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `recovery_ip_limits` (
  `ip_hmac` varchar(64) NOT NULL,
  `window_started_at` bigint(20) NOT NULL,
  `failure_count` int(11) NOT NULL DEFAULT 0,
  PRIMARY KEY (`ip_hmac`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `recovery_name_limits` (
  `name_hmac` varchar(64) NOT NULL,
  `recovery_attempts` int(11) NOT NULL DEFAULT 0,
  `recovery_attempts_hour` int(11) NOT NULL DEFAULT 0,
  `last_recovery_attempt` bigint(20) DEFAULT NULL,
  `recovery_locked` tinyint(4) NOT NULL DEFAULT 0,
  PRIMARY KEY (`name_hmac`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `recovery_name_rations` (
  `limit_id` varchar(64) NOT NULL,
  `window_started_at` bigint(20) NOT NULL,
  `checked_count` int(11) NOT NULL DEFAULT 0,
  PRIMARY KEY (`limit_id`),
  KEY `idx_window_started_at` (`window_started_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `recovery_probe_slots` (
  `slot_key` varchar(64) NOT NULL,
  `probe_at` bigint(20) NOT NULL,
  PRIMARY KEY (`slot_key`),
  KEY `idx_probe_at` (`probe_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `revoked_tokens` (
  `token_hash` varchar(64) NOT NULL,
  `revoked_at` bigint(20) NOT NULL,
  `expires_at` bigint(20) NOT NULL,
  PRIMARY KEY (`token_hash`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `server_audit` (
  `id` varchar(26) NOT NULL,
  `user_id` varchar(26) NOT NULL,
  `action` varchar(50) NOT NULL,
  `timestamp` bigint(20) NOT NULL,
  `request_hash` varchar(64) DEFAULT NULL,
  `commit_seq_range` text DEFAULT NULL,
  `client_signature` blob NOT NULL,
  `client_ip` varchar(45) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_sa_time` (`timestamp`),
  KEY `idx_sa_user` (`user_id`),
  CONSTRAINT `server_audit_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `server_instance` (
  `id` int(11) NOT NULL DEFAULT 1,
  `instance_id` binary(32) NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `share_pin_rate_limits` (
  `ip_hmac` varchar(64) NOT NULL,
  `window_started_at` bigint(20) NOT NULL,
  `failure_count` int(11) NOT NULL DEFAULT 0,
  PRIMARY KEY (`ip_hmac`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `share_views` (
  `id` varchar(26) NOT NULL,
  `share_id` varchar(43) NOT NULL,
  `viewed_at` bigint(20) NOT NULL,
  `viewer_ip_hmac` varchar(64) DEFAULT NULL,
  `user_agent_hmac` varchar(64) DEFAULT NULL,
  `owner_id` varchar(26) DEFAULT NULL,
  `notification_pending` tinyint(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (`id`),
  KEY `share_id` (`share_id`),
  KEY `idx_share_notifications` (`owner_id`,`notification_pending`),
  CONSTRAINT `share_views_ibfk_1` FOREIGN KEY (`share_id`) REFERENCES `shared_links` (`id`) ON DELETE CASCADE,
  CONSTRAINT `share_views_ibfk_2` FOREIGN KEY (`owner_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `shared_links` (
  `id` varchar(43) NOT NULL,
  `encrypted_blob` longblob NOT NULL,
  `created_by` varchar(26) NOT NULL,
  `created_at` bigint(20) NOT NULL,
  `expires_at` bigint(20) NOT NULL,
  `max_views` int(11) NOT NULL DEFAULT 1,
  `view_count` int(11) NOT NULL DEFAULT 0,
  `pin_hash` varchar(255) DEFAULT NULL,
  `pin_attempts` int(11) NOT NULL DEFAULT 0,
  `is_locked` tinyint(1) NOT NULL DEFAULT 0,
  `notify_on_view` tinyint(1) NOT NULL DEFAULT 1,
  PRIMARY KEY (`id`),
  KEY `created_by` (`created_by`),
  KEY `idx_shares_expiry` (`expires_at`),
  CONSTRAINT `shared_links_ibfk_1` FOREIGN KEY (`created_by`) REFERENCES `users` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `spent_challenges` (
  `challenge_hash` varchar(64) NOT NULL,
  `used_at` bigint(20) NOT NULL,
  PRIMARY KEY (`challenge_hash`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `sync_push_claims` (
  `user_id` varchar(26) NOT NULL,
  `claim_id` char(32) NOT NULL,
  `claimed_at` bigint(20) NOT NULL,
  PRIMARY KEY (`user_id`),
  CONSTRAINT `sync_push_claims_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `sync_staged_gate` (
  `id` int(11) NOT NULL,
  `claim_id` char(32) NOT NULL,
  `claimed_at` bigint(20) NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `sync_staged_objects` (
  `user_id` varchar(26) NOT NULL,
  `batch_id` varchar(26) NOT NULL,
  `idx` int(11) NOT NULL,
  `object_json` longtext NOT NULL,
  `size_bytes` int(11) NOT NULL,
  `created_at` bigint(20) NOT NULL,
  PRIMARY KEY (`user_id`,`batch_id`,`idx`),
  CONSTRAINT `sync_staged_objects_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `sync_staged_queue` (
  `user_id` varchar(26) NOT NULL,
  `claim_id` char(32) NOT NULL,
  `queued_at` bigint(20) NOT NULL,
  `seen_at` bigint(20) NOT NULL,
  PRIMARY KEY (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `sync_state` (
  `user_id` varchar(26) NOT NULL,
  `last_push_seq` bigint(20) NOT NULL DEFAULT 0,
  `last_pull_seq` bigint(20) NOT NULL DEFAULT 0,
  `last_activity` bigint(20) NOT NULL DEFAULT 0,
  `key_epoch` int(11) NOT NULL DEFAULT 0,
  PRIMARY KEY (`user_id`),
  CONSTRAINT `sync_state_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `team_log` (
  `seq` bigint(20) NOT NULL,
  `prev` char(64) NOT NULL,
  `hash` char(64) NOT NULL,
  `body` text NOT NULL,
  `sig` char(128) NOT NULL,
  `author` varchar(26) NOT NULL,
  `created_at` bigint(20) NOT NULL,
  PRIMARY KEY (`seq`),
  UNIQUE KEY `hash` (`hash`),
  KEY `idx_team_log_author` (`author`)
) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_general_ci;
CREATE TABLE `user_key_archives` (
  `id` varchar(26) NOT NULL,
  `user_id` varchar(26) NOT NULL,
  `signing_pk` binary(32) NOT NULL,
  `encryption_pk` binary(32) NOT NULL,
  `key_fingerprint` varchar(64) NOT NULL,
  `archived_at` bigint(20) NOT NULL,
  `successor_signing_pk` binary(32) DEFAULT NULL,
  `rotation_signature` binary(64) DEFAULT NULL,
  `authorization_signature` binary(64) DEFAULT NULL,
  `retired_seq` bigint(20) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_uka_user_time` (`user_id`,`archived_at`),
  CONSTRAINT `user_key_archives_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `user_key_material_archive` (
  `id` varchar(26) NOT NULL,
  `user_id` varchar(26) NOT NULL,
  `key_epoch` int(11) NOT NULL,
  `encrypted_keypair` blob NOT NULL,
  `argon2_salt` binary(16) DEFAULT NULL,
  `argon2_params` text DEFAULT NULL,
  `auth_salt` binary(16) DEFAULT NULL,
  `archived_at` bigint(20) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_ukma_user_time` (`user_id`,`archived_at`),
  CONSTRAINT `user_key_material_archive_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `users` (
  `id` varchar(26) NOT NULL,
  `username` varchar(255) NOT NULL,
  `signing_pk` blob NOT NULL,
  `encryption_pk` blob NOT NULL,
  `key_fingerprint` varchar(64) NOT NULL,
  `status` varchar(10) NOT NULL DEFAULT 'pending' CHECK (`status` in ('pending','active','revoked')),
  `is_admin` tinyint(1) NOT NULL DEFAULT 0,
  `encrypted_keypair` blob DEFAULT NULL,
  `argon2_salt` blob DEFAULT NULL,
  `auth_salt` blob DEFAULT NULL,
  `verify_salt` blob DEFAULT NULL,
  `auth_proof_hash` varchar(255) DEFAULT NULL,
  `argon2_params` varchar(255) DEFAULT NULL,
  `token_epoch` int(11) NOT NULL DEFAULT 0,
  `recovery_locked` tinyint(1) NOT NULL DEFAULT 0,
  `recovery_attempts` int(11) NOT NULL DEFAULT 0,
  `recovery_attempts_hour` int(11) NOT NULL DEFAULT 0,
  `last_recovery_attempt` bigint(20) DEFAULT NULL,
  `key_reset_until` bigint(20) DEFAULT NULL,
  `key_reset_by` varchar(26) DEFAULT NULL,
  `recovery_trusted_nets` text DEFAULT NULL,
  `recovery_unlock_hash` varchar(64) DEFAULT NULL,
  `recovery_unlock_until` bigint(20) DEFAULT NULL,
  `renamed_from` varchar(255) DEFAULT NULL,
  `created_at` bigint(20) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `username` (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `vault_objects` (
  `id` varchar(26) NOT NULL,
  `object_type` varchar(20) NOT NULL,
  `payload` longblob NOT NULL,
  `owner_id` varchar(26) NOT NULL,
  `write_policy` varchar(16) NOT NULL DEFAULT 'owner_only',
  `access_level` varchar(5) DEFAULT NULL,
  `dek_scope` varchar(8) DEFAULT NULL,
  `target_user_id` varchar(26) DEFAULT NULL,
  `parent_ref` varchar(26) DEFAULT NULL,
  `version` int(11) NOT NULL DEFAULT 1,
  `commit_seq` bigint(20) DEFAULT NULL,
  `is_deleted` tinyint(1) NOT NULL DEFAULT 0,
  `payload_hash` varchar(64) NOT NULL,
  `client_signature` blob DEFAULT NULL,
  `signature_user_id` varchar(26) DEFAULT NULL,
  `modified_at` bigint(20) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `signature_user_id` (`signature_user_id`),
  KEY `idx_vo_type` (`object_type`),
  KEY `idx_vo_owner` (`owner_id`),
  KEY `idx_vo_target` (`target_user_id`),
  KEY `idx_vo_parent` (`parent_ref`),
  KEY `idx_vo_modified` (`modified_at`),
  KEY `idx_vo_commit_seq` (`commit_seq`),
  CONSTRAINT `vault_objects_ibfk_1` FOREIGN KEY (`owner_id`) REFERENCES `users` (`id`),
  CONSTRAINT `vault_objects_ibfk_2` FOREIGN KEY (`target_user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE,
  CONSTRAINT `vault_objects_ibfk_3` FOREIGN KEY (`signature_user_id`) REFERENCES `users` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
CREATE TABLE `vault_team_log_copy` (
  `seq` bigint(20) NOT NULL,
  `hash` char(64) NOT NULL,
  `body` text NOT NULL,
  `sig` char(128) NOT NULL,
  `commit_token` char(32) DEFAULT NULL,
  PRIMARY KEY (`seq`)
) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_general_ci;
CREATE TABLE `write_acl` (
  `user_id` varchar(26) NOT NULL,
  `node_id` varchar(26) NOT NULL,
  `granted_at` bigint(20) NOT NULL,
  PRIMARY KEY (`user_id`,`node_id`),
  CONSTRAINT `write_acl_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
