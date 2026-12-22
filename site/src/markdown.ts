// Reads facts out of README.md and SECURITY.md. Every helper throws when its source is missing,
// so renaming a heading fails the tests instead of rendering an empty section.

/** Text under a heading, up to the next heading of the same or a higher level. */
export function section(md: string, headingText: string): string {
  const lines = md.split(/\r?\n/);
  const start = lines.findIndex((line) => /^#+ /.test(line) && line.replace(/^#+ /, '').trim() === headingText);
  if (start === -1) throw new Error(`heading "${headingText}" not found`);
  const nextHeading = new RegExp(`^#{1,${lines[start]!.indexOf(' ')}} `);

  const body: string[] = [];
  let inFence = false;
  for (const line of lines.slice(start + 1)) {
    if (line.startsWith('```')) inFence = !inFence;
    if (!inFence && nextHeading.test(line)) break;
    body.push(line);
  }
  return body.join('\n').trim();
}

/** Body rows of the first table under a heading, without the header and divider rows. */
export function table(md: string, headingText: string): string[][] {
  const rows = section(md, headingText)
    .split('\n')
    .filter((line) => line.startsWith('|'))
    .slice(2);
  if (rows.length === 0) throw new Error(`no table under "${headingText}"`);
  return rows.map((line) =>
    line
      .trim()
      .split(/(?<!\\)\|/)
      .slice(1, -1)
      .map((cell) => cell.trim().replaceAll('\\|', '|')),
  );
}

/** Body of the nth fenced code block in a language. */
export function fence(md: string, lang: string, index = 0): string {
  const blocks = [...md.replaceAll('\r\n', '\n').matchAll(/^```(\w+)\n([\s\S]*?)^```$/gm)].filter((m) => m[1] === lang);
  const body = blocks[index]?.[2];
  if (body === undefined) throw new Error(`\`\`\`${lang} block ${index} not found`);
  return body.trimEnd();
}

/** Splits a shell fence into commands, using the comments above each one as its caption. */
export function commands(shell: string): { caption: string; command: string }[] {
  return shell.split(/\n\s*\n/).map((block) => {
    const lines = block.split('\n');
    return {
      caption: lines
        .filter((line) => line.startsWith('# ') && !line.startsWith('# Exit codes'))
        .map((line) => line.slice(2))
        .join(' '),
      command: lines.filter((line) => !line.startsWith('#')).join('\n'),
    };
  });
}

/** Reads `# Exit codes: 0 = pass, 1 = ...` into `[code, meaning]` pairs. */
export function exitCodes(shell: string): [code: string, meaning: string][] {
  const line = shell.match(/^# Exit codes: (.+)$/m)?.[1];
  if (!line) throw new Error('no exit codes comment found');
  return line.split(', ').map((pair) => pair.split(' = ') as [string, string]);
}
