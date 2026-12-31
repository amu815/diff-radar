import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzeDiffFiles } from '../analyzers/rules.js';
import { parseUnifiedDiff } from '../parser/unified.js';

const RULE = 'SEC-INFRA-PERMISSION-WEAKENED';

function findings(path: string, lines: string[]) {
  const oldCount = lines.filter(line => !line.startsWith('+')).length;
  const newCount = lines.filter(line => !line.startsWith('-')).length;
  return analyzeDiffFiles(parseUnifiedDiff([
    `diff --git a/${path} b/${path}`,
    'index 1111111..2222222 100644',
    `--- a/${path}`,
    `+++ b/${path}`,
    `@@ -1,${oldCount} +1,${newCount} @@`,
    ...lines,
  ].join('\n'))).filter(f => f.ruleId === RULE);
}

describe('infrastructure permission changes', () => {
  it('flags newly added IAM wildcard actions in Terraform, JSON and multiline lists', () => {
    const tf = findings('infra/iam.tf', [
      ' data "aws_iam_policy_document" "role" {',
      '   statement {',
      '     effect = "Allow"',
      '-    actions = ["s3:GetObject"]',
      '+    actions = ["*"]',
      '   }',
      ' }',
    ]);
    assert.equal(tf.length, 1);
    assert.equal(tf[0]?.line, 4);
    assert.equal(tf[0]?.side, 'add');
    assert.equal(tf[0]?.severity, 'high');
    assert.match(tf[0]!.remediation, /least privilege|specific actions/i);
    assert.equal(findings('aws/policy.json', [
      ' "Effect": "Allow",',
      '+ "Action": "*"',
    ]).length, 1);
    assert.equal(findings('infra/iam.tf', [
      ' actions = [',
      '   "s3:GetObject",',
      '+  "*",',
      ' ]',
    ]).length, 1);
    assert.equal(findings('infra/iam.tf', [
      '+ Action = ["s3:GetObject", "*"]',
    ]).length, 1);
    assert.equal(findings('iam/cloudformation.yml', ['+ Action: "*"' ]).length, 1);
    assert.equal(findings('iam/cloudformation.yml', [' Action:', '+  - "*"']).length, 1);
  });

  it('ignores narrower actions, comments, unchanged context, removals, unrelated files and explicit Deny', () => {
    assert.equal(findings('infra/iam.tf', [
      ' actions = ["*"]',
      '-Action = "*"',
      '+Action = "s3:Get*" # previously "*"',
      '+# Action = "*"',
      '+// actions = ["*"]',
      '+Action = ["s3:GetObject"]',
    ]).length, 0);
    assert.equal(findings('policy.json', [
      ' "Effect": "Deny",',
      '+ "Action": "*"',
    ]).length, 0);
    assert.equal(findings('ui/config.json', ['+ "Action": "*"']).length, 0);
    assert.equal(findings('infra/event.tf', ['+ actions = ["*"]']).length, 0);
    assert.equal(findings('infra/iam.tf', [' /*', '+ Action = "*"', ' */']).length, 0);
    assert.equal(findings('src/custom.ts', ['+ const Action = "*"']).length, 0);
  });

  it('flags Kubernetes privileged containers and root user on added lines only', () => {
    const k8s = findings('k8s/deployment.yaml', [
      ' securityContext:',
      '-  privileged: false',
      '+  privileged: true # temporary',
      '-  runAsUser: 1000',
      '+  runAsUser: 0',
    ]);
    assert.deepEqual(k8s.map(f => f.line), [2, 3]);
    assert.ok(k8s.every(f => f.side === 'add'));
    assert.equal(findings('deployment.yaml', [
      ' apiVersion: apps/v1',
      ' kind: Deployment',
      '+ securityContext: { privileged: true, runAsUser: 0 }',
    ]).length, 2);
  });

  it('ignores safe Kubernetes values, comments, unrelated YAML and literal command content', () => {
    assert.equal(findings('kubernetes/deployment.yml', [
      '-privileged: true',
      '+privileged: false',
      '+runAsUser: 1000',
      '+# privileged: true',
      '+runAsUser: "0"',
      '+privileged: trueish',
      ' privileged: true',
      ' command: |',
      '+  privileged: true',
      '+  runAsUser: 0',
    ]).length, 0);
    assert.equal(findings('k8s/deployment.yml', [' metadata:', '   labels:', '+    privileged: true']).length, 0);
    assert.equal(findings('app/settings.yml', ['+privileged: true', '+runAsUser: 0']).length, 0);
    assert.equal(findings('k8s/configmap.yml', [
      ' apiVersion: v1',
      ' kind: ConfigMap',
      '+ privileged: true',
    ]).length, 0);
  });

  it('flags broad GitHub Actions permissions and all common pull_request_target trigger forms', () => {
    const path = '.github/workflows/ci.yml';
    assert.equal(findings(path, ['+permissions: write-all # reason']).length, 1);
    assert.equal(findings(path, ['+  permissions: "write-all"']).length, 1);
    assert.equal(findings(path, ['+on: pull_request_target']).length, 1);
    assert.equal(findings(path, ['+on: [push, pull_request_target]']).length, 1);
    assert.equal(findings(path, [' on:', '+  pull_request_target:']).length, 1);
    assert.equal(findings(path, [' on:', '+  - pull_request_target']).length, 1);
    assert.equal(findings(path, ['+on: ["push", "pull_request_target"]']).length, 1);
  });

  it('ignores benign workflow permissions, pull_request, comments, deletions and lookalike paths', () => {
    assert.equal(findings('.github/workflows/ci.yaml', [
      '-permissions: write-all',
      '+permissions: read-all',
      '+# permissions: write-all',
      '+on: [push, pull_request]',
      '+note: "pull_request_target"',
      '+on: pull_request_targeted',
      ' on: pull_request_target',
    ]).length, 0);
    assert.equal(findings('.github/workflows/ci.yml', [' jobs:', '+  pull_request_target:', '    env:', '+      permissions: write-all']).length, 0);
    assert.equal(findings('examples/workflows/ci.yml', ['+permissions: write-all', '+on: pull_request_target']).length, 0);
  });
});
