import { describe, expect, it } from 'vitest';
import { findTokens, findTokensInJsonl, redactTokens, tokenIdentity } from '../src/index.js';
import { mint } from './mint.js';

const token = mint();
const other = mint({ payload: { sub: 'account-8', iat: 1700000001 } });
const id = tokenIdentity(token).id;

const anthropicMessages = [
  { role: 'user', content: 'call the billing api' },
  {
    role: 'assistant',
    content: [
      { type: 'text', text: 'Calling it now.' },
      { type: 'tool_use', id: 'toolu_01', name: 'http_get', input: { url: 'https://example.test', headers: { authorization: `Bearer ${token}` } } },
    ],
  },
  {
    role: 'user',
    content: [{ type: 'tool_result', tool_use_id: 'toolu_01', content: [{ type: 'text', text: `refreshed: ${other}\n` }] }],
  },
];

const openaiMessages = [
  {
    role: 'assistant',
    content: null,
    tool_calls: [
      { id: 'call_1', type: 'function', function: { name: 'http_get', arguments: JSON.stringify({ headers: { authorization: `Bearer ${token}` } }) } },
    ],
  },
  { role: 'tool', tool_call_id: 'call_1', content: 'ok' },
];

describe('findTokens over provider message shapes', () => {
  it('finds a token in Anthropic tool_use input and tool_result content', () => {
    const findings = findTokens(anthropicMessages);
    expect(findings.map((f) => f.path)).toEqual([
      '[1].content[1].input.headers.authorization',
      '[2].content[0].content[0].text',
    ]);
    expect(findings[0]).toMatchObject({ canonical: true, id, alg: 'HS256', start: 7, end: 7 + token.length });
    expect(findings[1]?.id).toBe(tokenIdentity(other).id);
  });

  it('finds a token inside OpenAI tool_calls arguments, which is a JSON string', () => {
    const findings = findTokens({ model: 'any', messages: openaiMessages });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ path: 'messages[0].tool_calls[0].function.arguments', id, canonical: true });
  });

  it('never puts the token itself in a finding', () => {
    expect(JSON.stringify(findTokens(anthropicMessages))).not.toContain(token.split('.')[2]);
  });

  it('names a padded spelling as the same credential and says it was not canonical', () => {
    const [finding] = findTokens({ header: `${token}==` });
    expect(finding).toMatchObject({ canonical: false, id });
    expect(finding?.errorCode).toBeTypeOf('string');
    expect(finding?.end).toBe(token.length + 2);
  });

  it('reports a string shaped like a token that cannot be named', () => {
    const [finding] = findTokens('eyJub3QganNvbg.e30.AAAA');
    expect(finding?.canonical).toBe(false);
    expect(finding?.id).toBeUndefined();
    expect(finding?.errorCode).toBeTypeOf('string');
  });

  it('returns nothing for values with no token, including non JSON values', () => {
    expect(findTokens([{ role: 'user', content: 'hello eyJ and a.b.c' }, null, 3, undefined, new Date(0)])).toEqual([]);
  });

  it('survives a cyclic value', () => {
    const cyclic: Record<string, unknown> = { token };
    cyclic.self = cyclic;
    expect(findTokens(cyclic)).toHaveLength(1);
  });
});

describe('redactTokens', () => {
  it('replaces every token with its id and leaves the input untouched', () => {
    const before = JSON.stringify(anthropicMessages);
    const { value, findings } = redactTokens(anthropicMessages);
    const text = JSON.stringify(value);
    expect(findings).toHaveLength(2);
    expect(text).not.toContain(token);
    expect(text).not.toContain(other);
    expect(text).toContain(`Bearer [jws:${id}]`);
    expect(text).toContain(`refreshed: [jws:${tokenIdentity(other).id}]\\n`);
    expect(JSON.stringify(anthropicMessages)).toBe(before);
  });

  it('keeps OpenAI arguments parseable after redaction', () => {
    const { value } = redactTokens(openaiMessages);
    const args = JSON.parse(value[0]?.tool_calls?.[0]?.function.arguments ?? '{}') as { headers: { authorization: string } };
    expect(args.headers.authorization).toBe(`Bearer [jws:${id}]`);
  });

  it('redacts two spellings of one credential to the same text', () => {
    const { value } = redactTokens([token, `${token}=`]);
    expect(value[0]).toBe(`[jws:${id}]`);
    expect(value[1]).toBe(value[0]);
  });

  it('redacts a token shaped string it cannot name', () => {
    expect(redactTokens('x eyJub3QganNvbg.e30.AAAA y').value).toBe('x [jws:unidentified] y');
  });
});

describe('findTokensInJsonl', () => {
  it('reports the line of each finding and searches a truncated line as text', () => {
    const jsonl = [
      JSON.stringify({ messages: [{ role: 'user', content: 'hi' }] }),
      '',
      JSON.stringify({ messages: openaiMessages }),
      `{"messages":[{"role":"user","content":"${other}`,
    ].join('\n');
    const findings = findTokensInJsonl(jsonl);
    expect(findings.map((f) => [f.line, f.path, f.id])).toEqual([
      [3, 'messages[0].tool_calls[0].function.arguments', id],
      [4, '', tokenIdentity(other).id],
    ]);
  });
});
