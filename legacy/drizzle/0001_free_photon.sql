CREATE TABLE `alerts` (
	`id` int AUTO_INCREMENT NOT NULL,
	`workspaceId` int NOT NULL,
	`indicatorId` int,
	`alertKey` varchar(80) NOT NULL,
	`title` varchar(180) NOT NULL,
	`detail` text NOT NULL,
	`severity` enum('critical','high','medium','low') NOT NULL,
	`status` enum('open','acknowledged','resolved','dismissed') NOT NULL DEFAULT 'open',
	`assignedTo` int,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `alerts_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `audit_events` (
	`id` int AUTO_INCREMENT NOT NULL,
	`workspaceId` int NOT NULL,
	`actorUserId` int NOT NULL,
	`action` varchar(80) NOT NULL,
	`entityType` varchar(40) NOT NULL,
	`entityId` varchar(80),
	`metadata` text,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `audit_events_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `indicator_enrichments` (
	`id` int AUTO_INCREMENT NOT NULL,
	`indicatorId` int NOT NULL,
	`provider` varchar(80) NOT NULL,
	`reputation` int,
	`verdict` varchar(40),
	`rawSummary` text,
	`observedAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `indicator_enrichments_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `indicators` (
	`id` int AUTO_INCREMENT NOT NULL,
	`workspaceId` int NOT NULL,
	`sourceId` int,
	`type` enum('ipv4','ipv6','domain','url','hash_sha256','hash_md5','email') NOT NULL,
	`value` varchar(2048) NOT NULL,
	`normalizedValue` varchar(2048) NOT NULL,
	`severity` enum('critical','high','medium','low','unknown') NOT NULL DEFAULT 'unknown',
	`confidence` int NOT NULL DEFAULT 0,
	`riskScore` int NOT NULL DEFAULT 0,
	`firstSeenAt` timestamp NOT NULL DEFAULT (now()),
	`lastSeenAt` timestamp NOT NULL DEFAULT (now()),
	`tags` text,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `indicators_id` PRIMARY KEY(`id`),
	CONSTRAINT `indicators_workspace_normalized_unique` UNIQUE(`workspaceId`,`normalizedValue`)
);
--> statement-breakpoint
CREATE TABLE `intelligence_sources` (
	`id` int AUTO_INCREMENT NOT NULL,
	`workspaceId` int NOT NULL,
	`name` varchar(120) NOT NULL,
	`kind` varchar(40) NOT NULL,
	`status` enum('healthy','degraded','disabled') NOT NULL DEFAULT 'healthy',
	`lastSyncAt` timestamp,
	`recordsIngested` int NOT NULL DEFAULT 0,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `intelligence_sources_id` PRIMARY KEY(`id`),
	CONSTRAINT `sources_workspace_name_unique` UNIQUE(`workspaceId`,`name`)
);
--> statement-breakpoint
CREATE TABLE `workspace_members` (
	`workspaceId` int NOT NULL,
	`userId` int NOT NULL,
	`role` enum('analyst','manager','owner') NOT NULL DEFAULT 'analyst',
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `workspace_members_workspaceId_userId_pk` PRIMARY KEY(`workspaceId`,`userId`)
);
--> statement-breakpoint
CREATE TABLE `workspaces` (
	`id` int AUTO_INCREMENT NOT NULL,
	`name` varchar(120) NOT NULL,
	`slug` varchar(80) NOT NULL,
	`createdBy` int NOT NULL,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `workspaces_id` PRIMARY KEY(`id`),
	CONSTRAINT `workspaces_slug_unique` UNIQUE(`slug`)
);
--> statement-breakpoint
CREATE INDEX `alerts_workspace_idx` ON `alerts` (`workspaceId`);--> statement-breakpoint
CREATE INDEX `alerts_status_idx` ON `alerts` (`workspaceId`,`status`);--> statement-breakpoint
CREATE INDEX `audit_workspace_idx` ON `audit_events` (`workspaceId`,`createdAt`);--> statement-breakpoint
CREATE INDEX `audit_actor_idx` ON `audit_events` (`actorUserId`);--> statement-breakpoint
CREATE INDEX `enrichments_indicator_idx` ON `indicator_enrichments` (`indicatorId`);--> statement-breakpoint
CREATE INDEX `indicators_workspace_idx` ON `indicators` (`workspaceId`);--> statement-breakpoint
CREATE INDEX `indicators_severity_idx` ON `indicators` (`workspaceId`,`severity`);--> statement-breakpoint
CREATE INDEX `indicators_last_seen_idx` ON `indicators` (`workspaceId`,`lastSeenAt`);--> statement-breakpoint
CREATE INDEX `sources_workspace_idx` ON `intelligence_sources` (`workspaceId`);--> statement-breakpoint
CREATE INDEX `workspace_members_user_idx` ON `workspace_members` (`userId`);--> statement-breakpoint
CREATE INDEX `workspaces_created_by_idx` ON `workspaces` (`createdBy`);