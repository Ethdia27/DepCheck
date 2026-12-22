import { DepCheckError, errorMessage } from '@depcheck/core';
import { XMLParser } from 'fast-xml-parser';
import { asObject, type Json } from '../data.js';

/**
 * Entities are not expanded, which rules out XXE and entity-expansion attacks
 * from untrusted project files. Values stay strings so `1.10` survives.
 */
const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@',
  parseTagValue: false,
  parseAttributeValue: false,
  processEntities: false,
  removeNSPrefix: true,
  trimValues: true,
});

export function parseXml(file: string, content: string, root: string): Json {
  let document: Json;
  try {
    document = asObject(parser.parse(content, true));
  } catch (error) {
    throw new DepCheckError('PARSE_FAILED', `${file} is not valid XML: ${errorMessage(error)}`, {
      cause: error,
    });
  }
  if (!(root in document)) {
    throw new DepCheckError('PARSE_FAILED', `${file} has no <${root}> element`);
  }
  return asObject(document[root]);
}

/** Repeated elements become arrays, single ones do not; this evens it out. */
export function children(parent: unknown, name: string): unknown[] {
  const value = asObject(parent)[name];
  return value === undefined ? [] : Array.isArray(value) ? value : [value];
}

/** Text of an element, whether or not it also carries attributes. */
export function text(parent: unknown, name: string): string | undefined {
  const value = children(parent, name)[0];
  const raw = typeof value === 'object' && value !== null ? asObject(value)['#text'] : value;
  return typeof raw === 'string' && raw !== '' ? raw.trim() : undefined;
}
