import { z } from 'zod';

const requiredString = (description: string) => z.string().describe(description);
const optionalString = (description: string) => z.string().optional().describe(description);
const nullableString = (description: string) => z.string().nullable().describe(description);
const optionalNullableString = (description: string) => z.string().nullable().optional().describe(description);
const requiredUuid = (description: string) => z.string().uuid().describe(description);
const optionalNullableUuid = (description: string) => z.string().uuid().nullable().optional().describe(description);
const requiredTimestamp = (description: string) => z.string().describe(description);
const optionalTimestamp = (description: string) => z.string().nullable().optional().describe(description);
const sensitivity = z.enum(['public', 'internal', 'confidential', 'restricted']).describe('Data sensitivity used for policy matching.');
const environment = z.enum(['staging', 'production']).describe('Deployment environment used for policy matching.');
const urgency = z.enum(['low', 'normal', 'critical']).describe('Urgency used for policy matching.');

export const actionShape = {
  agent_id: requiredString('Stable identifier of the agent requesting the action; stored on the request when one is created.'),
  action_type: requiredString('Action category to evaluate, for example db_read, db_write, data_export, or api_call.'),
  target_resource: requiredString('Resource on which the action would run, for example production_db or customer_pii.'),
  sensitivity_level: sensitivity,
  environment: environment.optional().describe('Optional environment override; defaults to staging when omitted.'),
  urgency: urgency.optional().describe('Optional urgency override; defaults to normal when omitted.'),
  reason: optionalString('Optional business reason for the action; included in the evaluation and request record.'),
};

export const policyInputShape = {
  name: requiredString('Human-readable policy name; required when creating a policy.'),
  description: optionalString('Optional explanation of the policy intent and the actions it should block or require approval for.'),
  action_type: optionalString('Optional action category to match; leave unset to match every action type.'),
  target_resource: optionalString('Optional resource to match exactly; leave unset to match every resource.'),
  sensitivity_level: sensitivity.optional().describe('Optional sensitivity to match exactly; leave unset to match every sensitivity.'),
  environment: environment.optional().describe('Optional environment to match exactly; leave unset to match every environment.'),
  requires_approval: z.boolean().optional().describe('When true, matching actions become pending and require a human decision.'),
  auto_approve: z.boolean().optional().describe('When true, matching actions are approved automatically.'),
  hard_block: z.boolean().optional().describe('When true, matching actions are rejected; global hard blocks take precedence over tenant rules.'),
  priority: z.number().optional().describe('Evaluation priority; lower numbers run first. Defaults to 100.'),
};

const policyUpdateShape = {
  ...policyInputShape,
  name: optionalString('Optional new human-readable policy name.'),
};

const decisionOutput = z.object({
  status: z.enum(['approved', 'rejected', 'pending', 'expired']).describe('Policy outcome: auto-approved, blocked, awaiting human approval, or expired.'),
  decision_by: requiredString('Policy or default rule that produced the outcome.'),
  reason: requiredString('Human-readable explanation of the policy outcome.'),
  policy_id: optionalNullableUuid('UUID of the matched policy, when a specific policy produced the outcome.'),
  expires_at: optionalTimestamp('ISO timestamp after which a pending action expires, when applicable.'),
}).describe('Policy decision returned by the evaluator.');

const actionOutput = z.object({
  id: requiredUuid('UUID of the action_request.'),
  organization_id: nullableString('Tenant UUID that owns the request; null for global/admin actions.'),
  agent_id: requiredString('Agent that requested the action.'),
  action_type: requiredString('Action category that was evaluated.'),
  target_resource: requiredString('Resource targeted by the action.'),
  sensitivity_level: sensitivity,
  environment: environment,
  urgency: urgency,
  actor_identity: optionalNullableString('Optional corporate identity associated with the request.'),
  reason: optionalNullableString('Business reason supplied with the request.'),
  status: z.enum(['approved', 'rejected', 'pending', 'expired']).describe('Current lifecycle state of the action request.'),
  decision_by: requiredString('Policy or actor that decided the request.'),
  decision_reason: requiredString('Explanation of the current decision.'),
  policy_id: optionalNullableUuid('UUID of the matched policy, when applicable.'),
  created_at: requiredTimestamp('Timestamp when the action request was created.'),
  decided_at: optionalTimestamp('Timestamp when a human decided the request, if already decided.'),
  expires_at: optionalTimestamp('Timestamp after which a pending request expires, when applicable.'),
}).describe('Tracked action request and its current governance state.');

// Same fields as actionOutput, all optional, descriptions preserved (zod's .partial() drops them).
const actionOutputDryRunTolerant = z.object(
  Object.fromEntries(
    Object.entries(actionOutput.shape).map(([key, schema]) => [key, (schema as z.ZodTypeAny).optional().describe((schema as z.ZodTypeAny).description ?? key)]),
  ) as { [K in keyof typeof actionOutput.shape]: z.ZodOptional<(typeof actionOutput.shape)[K]> },
);

const policyOutput = z.object({
  id: requiredUuid('UUID of the policy.'),
  organization_id: nullableString('Owning tenant UUID; null for a global default policy.'),
  name: requiredString('Human-readable policy name.'),
  description: nullableString('Policy intent and the actions it should affect.'),
  action_type: nullableString('Action category matched by the policy, or null for all categories.'),
  target_resource: nullableString('Resource matched by the policy, or null for all resources.'),
  sensitivity_level: sensitivity.nullable().describe('Sensitivity matched by the policy, or null for all sensitivities.'),
  environment: environment.nullable().describe('Environment matched by the policy, or null for all environments.'),
  urgency: urgency.nullable().describe('Urgency matched by the policy, or null for all urgency levels.'),
  requires_approval: z.boolean().describe('Whether matching actions require human approval.'),
  auto_approve: z.boolean().describe('Whether matching actions are approved automatically.'),
  hard_block: z.boolean().describe('Whether matching actions are rejected.'),
  block_weekends: z.boolean().optional().describe('Whether matching actions are blocked on weekends.'),
  block_outside_hours: z.boolean().optional().describe('Whether matching actions are blocked outside work hours.'),
  work_hours_start: z.number().optional().describe('Start of the allowed work-hours window, as an hour from 0 to 23.'),
  work_hours_end: z.number().optional().describe('End of the allowed work-hours window, as an hour from 0 to 23.'),
  work_hours_tz: optionalString('IANA timezone used for work-hours and weekend checks.'),
  priority: z.number().describe('Evaluation priority; lower numbers run first.'),
  is_active: z.boolean().describe('Whether the policy currently participates in evaluation.'),
  created_at: requiredTimestamp('Timestamp when the policy was created.'),
  updated_at: requiredTimestamp('Timestamp when the policy was last updated.'),
  created_by_role: optionalNullableString('Who authored the policy: approver, admin, seed, or legacy_unverified (pre-roles rows).'),
  updated_by_role: optionalNullableString('Role of the last approver or admin who changed the policy, if any.'),
}).describe('Policy visible to the caller.');

const auditEntryOutput = z.object({
  id: requiredUuid('UUID of the audit entry.'),
  event_type: requiredString('Event category, such as action.created, policy.updated, or audit.read.'),
  entity_type: nullableString('Type of resource affected by the event.'),
  entity_id: nullableString('UUID of the affected resource, when applicable.'),
  actor: nullableString('Agent, service, or human actor associated with the event.'),
  actor_role: nullableString('Role of the actor, when recorded.'),
  metadata: z.record(z.string(), z.unknown()).describe('Structured event payload preserved without filtering.'),
  ip_address: optionalNullableString('Source IP address recorded for the event, when available.'),
  organization_id: nullableString('Tenant UUID that owns the event; null for global events.'),
  created_at: requiredTimestamp('Timestamp when the event was recorded.'),
  effective_actor_role: optionalNullableString('Actor role after append-only corrections; unverified when a later attribution.corrected event applies.'),
  attribution_status: optionalNullableString('verified, unverified, or not_applicable, derived from append-only correction events.'),
  attribution_correction_id: optionalNullableString('UUID of the attribution.corrected event that applies to this row, if any.'),
}).describe('Append-only audit record.');

export const toolDefinitions = {
  check_policy: {
    title: 'Check policy without creating an action',
    description: 'Evaluate an action against active tenant and global policies without persisting a request. Use for a preflight decision; use request_action to create a governed action and any required approval flow. Returns the same decision as request_action but creates no rows and sends no notifications.',
    inputSchema: actionShape,
    outputSchema: decisionOutput,
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  request_action: {
    title: 'Request a governed action',
    description: 'Create an action_request after policy evaluation and store its decision; unlike check_policy, this persists evidence and can trigger human approval. Use when the action must proceed through governance, not for a dry run. Pending results wait for a human approver (Telegram or an approver key); repeated calls create separate requests.',
    inputSchema: actionShape,
    outputSchema: actionOutputDryRunTolerant.extend({
      decision: decisionOutput,
      dry_run: z.boolean().optional().describe('True for the public demo key: the decision is evaluated but no action_request row is stored, so row fields such as id are omitted.'),
    }).describe('Created action request with the evaluated decision; in dry-run only the echoed input and decision are present.'),
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  approve_action: {
    title: 'Approve a pending action',
    description: 'Approve one pending action_request in your tenant and record the approver decision in its audit trail. Use only for a pending UUID returned by request_action or list_pending_actions; use reject_action to deny it. Approved, rejected, or expired actions are not changed, and repeated approvals fail instead of creating another decision. Requires an approver key; agent keys receive 403.',
    inputSchema: { id: requiredUuid('UUID of the pending action_request to approve.') },
    outputSchema: z.object({
      outcome: z.literal('APPROVED').describe('Confirmation that the pending action was approved.'),
      id: requiredUuid('UUID of the approved action_request.'),
      status: z.literal('approved').describe('Lifecycle state after approval.'),
      decision_by: requiredString('Actor recorded for the approval.'),
      decision_reason: requiredString('Explanation recorded for the approval.'),
      decided_at: requiredTimestamp('Timestamp when the approval was recorded.'),
    }).describe('Result of approving a pending action.'),
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  reject_action: {
    title: 'Reject a pending action',
    description: 'Reject one pending action_request in your tenant and record the approver decision in its audit trail. Use for a pending UUID returned by request_action or list_pending_actions; use approve_action to allow it. Approved, rejected, or expired actions are not changed, and repeated rejections fail instead of creating another decision. Requires an approver key; agent keys receive 403.',
    inputSchema: { id: requiredUuid('UUID of the pending action_request to reject.') },
    outputSchema: z.object({
      outcome: z.literal('REJECTED').describe('Confirmation that the pending action was rejected.'),
      id: requiredUuid('UUID of the rejected action_request.'),
      status: z.literal('rejected').describe('Lifecycle state after rejection.'),
      decision_by: requiredString('Actor recorded for the rejection.'),
      decision_reason: requiredString('Explanation recorded for the rejection.'),
      decided_at: requiredTimestamp('Timestamp when the rejection was recorded.'),
    }).describe('Result of rejecting a pending action.'),
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  get_audit_trail: {
    title: 'Read audit history',
    description: 'Return the newest audit_log entries for your tenant, or global entries for admin. Use for compliance evidence, not to find pending approvals; use list_pending_actions for those. Non-demo reads also append an audit.read event, so this is not side-effect-free even though entries are only selected.',
    inputSchema: {
      limit: z.number().int().min(1).max(200).optional().describe('Maximum entries to return, from 1 to 200; defaults to 20.'),
    },
    outputSchema: z.object({
      entries: z.array(auditEntryOutput).describe('Audit entries in newest-first order.'),
      count: z.number().int().describe('Number of entries returned in this response.'),
    }).describe('Audit history response.'),
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  list_policies: {
    title: 'List active policies',
    description: 'List active policies visible to your tenant plus global defaults, ordered by priority. Use to inspect current enforcement before check_policy or policy changes; use list_pending_actions for approval work. No policies or audit rows are changed and no audit entry is written. Requires an approver key; agent keys receive 403.',
    inputSchema: {},
    outputSchema: z.object({
      policies: z.array(policyOutput).describe('Active policies visible to the caller, ordered by priority.'),
      count: z.number().int().describe('Number of policies returned.'),
    }).describe('Policy listing response.'),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  add_policy: {
    title: 'Create a policy',
    description: 'Create an active policy for your tenant and append policy.created to its audit log. Use for a new rule; use update_policy to change an existing UUID or delete_policy to disable it. Global policies require the admin key; duplicate names are allowed, so repeated calls create separate policies. Requires an approver key; agent keys receive 403.',
    inputSchema: policyInputShape,
    outputSchema: policyOutput,
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  update_policy: {
    title: 'Update a policy',
    description: 'Update fields of one policy UUID owned by your tenant and append policy.updated to its audit log. Use to change a rule in place; use add_policy for a new rule or delete_policy to disable it. Unknown or cross-tenant UUIDs return 404, and repeating the same update is idempotent. Requires an approver key; agent keys receive 403.',
    inputSchema: {
      id: requiredUuid('UUID of the policy to update.'),
      ...policyUpdateShape,
    },
    outputSchema: policyOutput,
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  delete_policy: {
    title: 'Delete a policy',
    description: 'Soft-delete one policy UUID by setting is_active=false and appending policy.deleted to its audit log. Use to retire a rule without erasing history; use update_policy to edit it or add_policy to replace it. Only your tenant\'s policy is affected; the row and audit evidence remain. Requires an approver key; agent keys receive 403.',
    inputSchema: { id: requiredUuid('UUID of the policy to disable.') },
    outputSchema: z.object({
      deleted: requiredUuid('UUID of the policy that was soft-deleted.'),
    }).describe('Confirmation that the policy was disabled.'),
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
  },
  list_pending_actions: {
    title: 'List pending action requests',
    description: 'List action_requests still awaiting a human decision, oldest first, for your tenant. Use to find UUIDs for approve_action or reject_action; use get_audit_trail for the decision history. Approved, rejected, and expired requests are excluded, and no audit entry is written. Requires an approver key; agent keys receive 403.',
    inputSchema: {
      limit: z.number().int().min(1).max(100).optional().describe('Maximum pending actions to return, from 1 to 100; defaults to 50.'),
    },
    outputSchema: z.object({
      actions: z.array(actionOutput).describe('Pending action requests in oldest-first order.'),
      count: z.number().int().describe('Number of pending actions returned.'),
    }).describe('Pending-action listing response.'),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
} as const;

export type ReinsToolName = keyof typeof toolDefinitions;
