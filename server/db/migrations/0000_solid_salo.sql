CREATE TABLE `findings` (
	`id` text PRIMARY KEY NOT NULL,
	`scan_id` text NOT NULL,
	`severity` text NOT NULL,
	`category` text NOT NULL,
	`title` text NOT NULL,
	`description` text NOT NULL,
	`evidence` text NOT NULL,
	`remediation` text NOT NULL,
	`cwe_id` text NOT NULL,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`scan_id`) REFERENCES `scans`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `findings_scan_id_idx` ON `findings` (`scan_id`);--> statement-breakpoint
CREATE INDEX `findings_severity_idx` ON `findings` (`scan_id`,`severity`);--> statement-breakpoint
CREATE TABLE `scan_checks` (
	`id` text PRIMARY KEY NOT NULL,
	`scan_id` text NOT NULL,
	`name` text NOT NULL,
	`category` text NOT NULL,
	`status` text DEFAULT 'pending' NOT NULL,
	`duration_ms` integer DEFAULT 0,
	`findings_count` integer DEFAULT 0,
	`error` text,
	FOREIGN KEY (`scan_id`) REFERENCES `scans`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `scan_checks_scan_id_idx` ON `scan_checks` (`scan_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `scan_checks_unique_idx` ON `scan_checks` (`scan_id`,`name`);--> statement-breakpoint
CREATE TABLE `scan_events` (
	`id` text PRIMARY KEY NOT NULL,
	`scan_id` text NOT NULL,
	`type` text NOT NULL,
	`message` text NOT NULL,
	`data` text,
	`timestamp` integer NOT NULL,
	FOREIGN KEY (`scan_id`) REFERENCES `scans`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `scan_events_scan_id_idx` ON `scan_events` (`scan_id`);--> statement-breakpoint
CREATE INDEX `scan_events_cursor_idx` ON `scan_events` (`scan_id`,`timestamp`);--> statement-breakpoint
CREATE TABLE `scans` (
	`id` text PRIMARY KEY NOT NULL,
	`user_id` text DEFAULT 'anonymous' NOT NULL,
	`url` text NOT NULL,
	`type` text DEFAULT 'static' NOT NULL,
	`status` text DEFAULT 'pending' NOT NULL,
	`started_at` integer NOT NULL,
	`completed_at` integer,
	`duration_ms` integer,
	`error` text,
	`summary` text DEFAULT '{"critical":0,"high":0,"medium":0,"low":0,"info":0,"total":0}' NOT NULL,
	`progress` text,
	`config` text,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `scans_user_id_idx` ON `scans` (`user_id`);--> statement-breakpoint
CREATE INDEX `scans_status_idx` ON `scans` (`status`);--> statement-breakpoint
CREATE TABLE `screenshots` (
	`id` text PRIMARY KEY NOT NULL,
	`scan_id` text NOT NULL,
	`name` text NOT NULL,
	`storage_key` text NOT NULL,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`scan_id`) REFERENCES `scans`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `screenshots_scan_name_idx` ON `screenshots` (`scan_id`,`name`);