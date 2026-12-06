import assert from 'node:assert/strict';
import test from 'node:test';
import { z } from 'zod';
import { toolDefinitions } from '../build/mcp-definitions.js';

const expected = [
  'check_policy', 'request_action', 'approve_action', 'reject_action', 'get_audit_trail',
  'list_policies', 'add_policy', 'update_policy', 'delete_policy', 'list_pending_actions',
];

test('all ten tools have differentiated titles, purposes and usage boundaries', () => {
  assert.deepEqual(Object.keys(toolDefinitions), expected);
  for (const [name, definition] of Object.entries(toolDefinitions)) {
    assert.ok(definition.title.length > name.length, `${name}: title must be meaningful`);
    assert.notEqual(definition.description.toLowerCase().trim(), name);
    assert.ok(definition.description.length >= 100 && definition.description.length <= 650, `${name}: concise description`);
    assert.match(definition.description, /use /i, `${name}: usage guidance`);
    assert.match(definition.description, /use [a-z_]+/i, `${name}: explicit alternative`);
  }
  assert.match(toolDefinitions.check_policy.description, /request_action/);
  assert.match(toolDefinitions.request_action.description, /check_policy/);
});

test('every input property and every output field is documented', () => {
  for (const [name, definition] of Object.entries(toolDefinitions)) {
    for (const [property, schema] of Object.entries(definition.inputSchema)) {
      assert.ok(schema.description && schema.description.trim().length > 0, `${name}.${property} has no description`);
    }
    assert.ok(definition.outputSchema.description && definition.outputSchema.description.trim().length > 0, `${name}: undocumented output schema`);
    assertDocumented(definition.outputSchema, name);
  }
});

function assertDocumented(schema, path) {
  if (schema instanceof z.ZodObject) {
    for (const [key, child] of Object.entries(schema.shape)) {
      assert.ok(child.description && child.description.trim().length > 0, `${path}.${key} lacks a description`);
      assertDocumented(child, `${path}.${key}`);
    }
  } else if (schema instanceof z.ZodArray) {
    assertDocumented(schema.element, `${path}[]`);
  } else if (schema instanceof z.ZodOptional || schema instanceof z.ZodNullable) {
    assertDocumented(schema.unwrap(), path);
  }
}

test('annotations match verified side effects', () => {
  assert.equal(toolDefinitions.get_audit_trail.annotations.readOnlyHint, false, 'get_audit_trail writes audit.read');
  assert.equal(toolDefinitions.get_audit_trail.annotations.idempotentHint, false, 'get_audit_trail writes on each read');
  assert.equal(toolDefinitions.delete_policy.annotations.destructiveHint, true, 'delete_policy disables a policy');
  for (const name of ['check_policy', 'list_policies', 'list_pending_actions']) {
    assert.equal(toolDefinitions[name].annotations.readOnlyHint, true, `${name} is a pure read`);
    assert.equal(toolDefinitions[name].annotations.destructiveHint, false);
    assert.equal(toolDefinitions[name].annotations.idempotentHint, true);
  }
  for (const name of ['request_action', 'add_policy']) {
    assert.equal(toolDefinitions[name].annotations.idempotentHint, false, `${name} creates new rows`);
  }
  assert.equal(toolDefinitions.update_policy.annotations.idempotentHint, true);
  for (const definition of Object.values(toolDefinitions)) {
    assert.equal(definition.annotations.openWorldHint, true);
  }
});
