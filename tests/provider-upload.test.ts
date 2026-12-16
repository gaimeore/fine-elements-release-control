/**
 * uploadVersion exit handling (RC9 L-035). wrangler 4.124.0 `versions upload`
 * creates the version, prints its id, then exits 1 when the script has
 * previews enabled and the token cannot read the account workers.dev
 * subdomain. A fake command runner stands in for wrangler; no provider is
 * contacted.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import {
  CloudflareWorkersDeploymentProvider,
  IndeterminateDeploymentError,
  type CommandResult,
} from '../runner/deploy/provider.ts';

const TAG = 'fe-00000000-0000-4000-8000-0000000000aa';
const CREATED = '00000000-0000-4000-8000-000000000001';
const OTHER = '00000000-0000-4000-8000-000000000002';

// stdout and stderr lines captured from wrangler 4.124.0 against a local API mock (403 code 10000 on /workers/subdomain).
const UPLOAD_STDOUT = [
  'Total Upload: 0.15 KiB / gzip: 0.14 KiB',
  'Worker Startup Time: 1 ms',
  'Uploaded public-worker (0.02 sec)',
  `Worker Version ID: ${CREATED}`,
  '',
  'Getting User settings...',
].join('\n');
const PREVIEW_STDERR = '\n  Authentication error [code: 10000]\n\nX [ERROR] Spread syntax requires ...iterable[Symbol.iterator] to be a function\n';

function versionsList(...entries: readonly [string, string | null][]): string {
  return JSON.stringify(entries.map(([id, tag]) => ({ id, annotations: tag === null ? {} : { 'workers/tag': tag } })));
}

function provider(upload: CommandResult, list: string) {
  const calls: string[] = [];
  const p = new CloudflareWorkersDeploymentProvider({
    accountId: 'account-test',
    workerName: 'public-worker',
    wranglerBin: 'wrangler',
    commandRunner: {
      async run(_command, args) {
        const verb = `${args[0]} ${args[1]}`;
        calls.push(verb);
        if (verb === 'versions upload') return upload;
        if (verb === 'versions list') return { exitCode: 0, stdout: list, stderr: '' };
        throw new Error(`unexpected command ${verb}`);
      },
    },
  });
  return { p, calls };
}

describe('uploadVersion exit handling', () => {
  test('exit 0 resolves the tagged version (unchanged)', async () => {
    const { p, calls } = provider({ exitCode: 0, stdout: UPLOAD_STDOUT, stderr: '' }, versionsList([OTHER, 'fe-old'], [CREATED, TAG]));
    assert.deepEqual(await p.uploadVersion('dist', TAG), { providerVersionId: CREATED });
    assert.deepEqual(calls, ['versions upload', 'versions list']);
  });

  test('L-035: exit 1 after a printed version id that the tag lookup confirms returns that version', async () => {
    const { p, calls } = provider({ exitCode: 1, stdout: UPLOAD_STDOUT, stderr: PREVIEW_STDERR }, versionsList([OTHER, 'fe-old'], [CREATED, TAG]));
    assert.deepEqual(await p.uploadVersion('dist', TAG), { providerVersionId: CREATED });
    assert.deepEqual(calls, ['versions upload', 'versions list']);
  });

  test('exit 1 with a printed id that differs from the tagged version fails', async () => {
    const { p } = provider({ exitCode: 1, stdout: UPLOAD_STDOUT, stderr: PREVIEW_STDERR }, versionsList([OTHER, TAG]));
    await assert.rejects(p.uploadVersion('dist', TAG), /printed version does not match the tagged version/);
  });

  test('exit 1 with a printed id but no tagged version fails closed', async () => {
    const { p } = provider({ exitCode: 1, stdout: UPLOAD_STDOUT, stderr: PREVIEW_STDERR }, versionsList([OTHER, 'fe-old']));
    await assert.rejects(p.uploadVersion('dist', TAG), /expected exactly one match, got 0/);
  });

  test('exit 1 without a printed id is rejected and never lists', async () => {
    const { p, calls } = provider({ exitCode: 1, stdout: 'Total Upload: 0.15 KiB\n', stderr: 'Authentication error [code: 10000]' }, versionsList([CREATED, TAG]));
    await assert.rejects(p.uploadVersion('dist', TAG), (error: unknown) => error instanceof Error && error.name === 'Error' && /command was rejected/.test(error.message));
    assert.deepEqual(calls, ['versions upload']);
  });

  test('exit 1 without a printed id stays indeterminate when the output says so', async () => {
    const { p } = provider({ exitCode: 1, stdout: '', stderr: 'request timed out' }, versionsList([CREATED, TAG]));
    await assert.rejects(p.uploadVersion('dist', TAG), IndeterminateDeploymentError);
  });

  test('exit 1 with two printed ids is rejected', async () => {
    const { p, calls } = provider({ exitCode: 1, stdout: `${UPLOAD_STDOUT}\nWorker Version ID: ${OTHER}\n`, stderr: PREVIEW_STDERR }, versionsList([CREATED, TAG]));
    await assert.rejects(p.uploadVersion('dist', TAG), /command was rejected/);
    assert.deepEqual(calls, ['versions upload']);
  });

  test('a version id inside another line is not accepted', async () => {
    const { p } = provider({ exitCode: 1, stdout: `note: Worker Version ID: ${CREATED}\n`, stderr: PREVIEW_STDERR }, versionsList([CREATED, TAG]));
    await assert.rejects(p.uploadVersion('dist', TAG), /command was rejected/);
  });
});
