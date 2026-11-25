import {
  toolDefinitions as fullToolDefinitions,
  getToolDefinitions as getFullToolDefinitions,
  callTool as callFullTool
} from './mcpTools.js';
import {
  toolDefinitions as simpleToolDefinitions,
  getToolDefinitions as getSimpleToolDefinitions,
  callTool as callSimpleTool
} from './mcpToolsSimple.js';
import {
  toolDefinitions as durdrawToolDefinitions,
  getToolDefinitions as getDurdrawToolDefinitions,
  callTool as callDurdrawTool
} from './mcpDurdraw.js';
import { randomUUID } from 'node:crypto';
import { recordAuditEvent } from './auditClient.js';
import { getLogContext } from './terminalLogging.js';

const SIMPLE_TOOLSET_KEYS = new Set(['simple', 'simplified']);
const DURDRAW_TOOLSET_KEYS = new Set(['durdraw', 'dur']);

export function createAuditedCallTool(callTool, options = {}) {
  const emit = options.recordAuditEvent || recordAuditEvent;
  const contextProvider = options.getLogContext || getLogContext;
  const source = options.source || 'notty.mcp';

  return async function auditedCallTool(name, args = {}) {
    const callId = randomUUID();
    const startedAt = process.hrtime.bigint();
    const context = contextProvider() || {};
    const common = {
      source,
      sessionId: context.session_id || context.sessionId,
      turnId: context.turn_id || context.turnId,
      agentId: context.agent_id || context.agentId || context.subject,
      traceId: callId,
    };

    await emit({
      ...common,
      eventType: 'tool.request',
      payload: {
        callId,
        tool: name,
        arguments: args,
        transport: context.transport || null,
        protocol: context.protocol || null,
        route: context.route || null,
      },
    });

    try {
      const result = await callTool(name, args);
      await emit({
        ...common,
        eventType: 'tool.result',
        payload: {
          callId,
          tool: name,
          durationMs: Number(process.hrtime.bigint() - startedAt) / 1e6,
          isError: result?.isError === true,
          result,
        },
      });
      return result;
    } catch (error) {
      await emit({
        ...common,
        eventType: 'tool.error',
        payload: {
          callId,
          tool: name,
          durationMs: Number(process.hrtime.bigint() - startedAt) / 1e6,
          error: {
            name: error?.name || 'Error',
            code: error?.code || null,
            message: error?.message || String(error),
          },
        },
      });
      throw error;
    }
  };
}

function auditedToolset(mode, toolDefinitions, getToolDefinitions, callTool) {
  return {
    mode,
    toolDefinitions,
    getToolDefinitions,
    callTool: createAuditedCallTool(callTool, { source: `notty.mcp.${mode}` }),
  };
}

export function getToolsetMode(value = process.env.NOTTY_MCP_TOOLSET) {
  if (typeof value !== 'string') {
    return 'full';
  }
  const normalized = value.trim().toLowerCase();
  if (SIMPLE_TOOLSET_KEYS.has(normalized)) {
    return 'simple';
  }
  if (DURDRAW_TOOLSET_KEYS.has(normalized)) {
    return 'durdraw';
  }
  return 'full';
}

export function getMcpToolset(mode = getToolsetMode()) {
  if (mode === 'simple') {
    return auditedToolset(mode, simpleToolDefinitions, getSimpleToolDefinitions, callSimpleTool);
  }

  if (mode === 'durdraw') {
    return auditedToolset(mode, durdrawToolDefinitions, getDurdrawToolDefinitions, callDurdrawTool);
  }

  return auditedToolset(mode, fullToolDefinitions, getFullToolDefinitions, callFullTool);
}
