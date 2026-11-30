// The computational note (docs/note) runs a copy of the shipped core in its figures.
// This test keeps that copy byte-identical to the <script id="shk-core"> block of index.html.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, scriptById } from './helpers.mjs';

test('docs/note/site.js contains the shk-core block of index.html verbatim', () => {
  const site = readFileSync(join(ROOT, 'docs', 'note', 'site.js'), 'utf8');
  assert.ok(site.includes(scriptById('shk-core') + '// CORE-END'),
    'the core in docs/note/site.js differs from index.html: copy the shk-core block between CORE-BEGIN and CORE-END');
});
