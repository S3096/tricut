import DOMPurify from "dompurify";
import { marked } from "marked";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

export function renderSafeAssistantMarkdown(llmResponse: string): string {
  return DOMPurify.sanitize(marked.parse(llmResponse) as string);
}

export const _ref = McpServer;
