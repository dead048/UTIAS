CREATE TABLE `report_runs` (
	`id` int AUTO_INCREMENT NOT NULL,
	`scheduleId` int,
	`workspaceId` int NOT NULL,
	`status` enum('running','completed','failed') NOT NULL DEFAULT 'running',
	`format` enum('json','csv','markdown') NOT NULL,
	`content` text,
	`error` text,
	`startedAt` timestamp NOT NULL DEFAULT (now()),
	`completedAt` timestamp,
	CONSTRAINT `report_runs_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `report_schedules` (
	`id` int AUTO_INCREMENT NOT NULL,
	`workspaceId` int NOT NULL,
	`createdBy` int NOT NULL,
	`name` varchar(120) NOT NULL,
	`cadence` varchar(80) NOT NULL,
	`format` enum('json','csv','markdown') NOT NULL DEFAULT 'markdown',
	`enabled` int NOT NULL DEFAULT 1,
	`taskUid` varchar(120),
	`lastRunAt` timestamp,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`updatedAt` timestamp NOT NULL DEFAULT (now()) ON UPDATE CURRENT_TIMESTAMP,
	CONSTRAINT `report_schedules_id` PRIMARY KEY(`id`),
	CONSTRAINT `report_schedules_task_uid_unique` UNIQUE(`taskUid`)
);
--> statement-breakpoint
CREATE INDEX `report_runs_workspace_idx` ON `report_runs` (`workspaceId`,`startedAt`);--> statement-breakpoint
CREATE INDEX `report_runs_schedule_idx` ON `report_runs` (`scheduleId`);--> statement-breakpoint
CREATE INDEX `report_schedules_workspace_idx` ON `report_schedules` (`workspaceId`);