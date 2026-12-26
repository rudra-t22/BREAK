const KEY_PATTERN = /sk-(proj-|ant-)?[A-Za-z0-9_-]{16,}/g;

export function redactKeys(text: string) {
  return text.replace(KEY_PATTERN, "sk-********");
}
