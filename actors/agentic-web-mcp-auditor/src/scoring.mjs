import { TRACKED_AI_BOTS } from './probes.mjs';

/**
 * Transparent 0-100 AI Agent & MCP Readiness Scoring Engine.
 *
 * Weights (Total = 100):
 * - LLM Context (/llms.txt + /llms-full.txt):          20 pts
 * - MCP Discovery & Protocol Support:                  20 pts
 * - Agent Manifests & Well-Known Cards (A2A / OAW):    20 pts
 * - AI Crawler Policy (/robots.txt):                   15 pts
 * - Structured Data (JSON-LD) & OpenAPI/Swagger:       15 pts
 * - Agent Interoperability (CORS + x402 Payments):     10 pts
 */
export function scoreAgentReadiness(audit) {
  const recommendations = [];

  // 1. LLM Context (max 20)
  let llmContextScore = 0;
  if (audit.llmsTxt.found) llmContextScore += 15;
  else {
    recommendations.push({
      priority: 'high',
      category: 'llm-context',
      title: 'Publish /llms.txt',
      action: 'Add a concise Markdown /llms.txt at your domain root summarizing core capabilities, API endpoints, and documentation links for AI agents.',
      potentialPoints: 15,
    });
  }
  if (audit.llmsFullTxt.found) llmContextScore += 5;
  else {
    recommendations.push({
      priority: 'low',
      category: 'llm-context',
      title: 'Add /llms-full.txt for deep context',
      action: 'Provide /llms-full.txt containing expanded reference docs so LLM clients can ingest complete context in one fetch.',
      potentialPoints: 5,
    });
  }

  // 2. MCP Discovery & Protocol (max 20)
  let mcpScore = 0;
  const hasLiveMcp =
    audit.wellKnown.mcpJson.found ||
    audit.mcpEndpoint.detected ||
    (audit.openAgenticWeb.agentMcp.found && audit.openAgenticWeb.agentMcp.available !== false);
  const hasStaticMcpCard = audit.openAgenticWeb.agentMcp.found;

  if (hasLiveMcp) {
    mcpScore += 15;
  } else if (hasStaticMcpCard) {
    mcpScore += 10;
    recommendations.push({
      priority: 'medium',
      category: 'mcp',
      title: 'Expose a live MCP Streamable HTTP endpoint',
      action: 'Your site declares /agent-mcp.json (static bundle), but no active MCP server card at /.well-known/mcp.json. Host a Streamable HTTP /mcp facade for live tool execution.',
      potentialPoints: 5,
    });
  } else {
    recommendations.push({
      priority: 'high',
      category: 'mcp',
      title: 'Publish /.well-known/mcp.json server card',
      action: 'Expose /.well-known/mcp.json declaring protocolVersion, transports, and MCP endpoint URL so MCP-native agents can auto-discover your tools.',
      potentialPoints: 15,
    });
  }

  if (audit.cors.exposesMcpHeaders || (audit.mcpEndpoint.transports?.length || 0) > 0) {
    mcpScore += 5;
  } else if (hasLiveMcp || hasStaticMcpCard) {
    recommendations.push({
      priority: 'low',
      category: 'mcp',
      title: 'Expose MCP transport & protocol headers',
      action: 'Include Access-Control-Expose-Headers: MCP-Protocol-Version, Mcp-Session-Id and declare transports in your MCP card.',
      potentialPoints: 5,
    });
  }
  mcpScore = Math.min(20, mcpScore);

  // 3. Agent Manifests & Well-Known Cards (max 20)
  let agentCardsScore = 0;
  const hasA2A = audit.wellKnown.agentJson.found;
  const hasOawManifest =
    audit.openAgenticWeb.agentManifest.found ||
    audit.wellKnown.nsdeployJson.found ||
    audit.wellKnown.nsdeployAgentJson.found;
  const hasAiPlugin = audit.wellKnown.aiPluginJson.found;

  if (hasA2A) agentCardsScore += 10;
  if (hasOawManifest) agentCardsScore += 12;
  if (hasAiPlugin && agentCardsScore < 20) agentCardsScore += 5;
  agentCardsScore = Math.min(20, agentCardsScore);

  if (!hasA2A && !hasOawManifest) {
    recommendations.push({
      priority: 'high',
      category: 'agent-discovery',
      title: 'Publish /.well-known/agent.json or /agent-manifest.json',
      action: 'Add an A2A Agent Card (/.well-known/agent.json) and/or Open Agentic Web MVP 0.3 /agent-manifest.json declaring agent capabilities and skills.',
      potentialPoints: 20,
    });
  } else if (!hasA2A) {
    recommendations.push({
      priority: 'medium',
      category: 'agent-discovery',
      title: 'Add A2A /.well-known/agent.json card',
      action: 'Complement existing manifests with /.well-known/agent.json for Google A2A / cross-framework agent interoperability.',
      potentialPoints: Math.max(0, 20 - agentCardsScore),
    });
  }

  // 4. AI Crawler Policy (/robots.txt) (max 15)
  let robotsScore = 0;
  const allowedBots = TRACKED_AI_BOTS.filter(
    (bot) => audit.robotsTxt.aiBots[bot] === 'allowed' || audit.robotsTxt.aiBots[bot] === 'partial',
  );
  const blockedBots = TRACKED_AI_BOTS.filter((bot) => audit.robotsTxt.aiBots[bot] === 'disallowed');

  if (audit.robotsTxt.found) {
    robotsScore += 3;
    robotsScore += Math.round((allowedBots.length / TRACKED_AI_BOTS.length) * 10);
    if (audit.robotsTxt.explicitAiRulesCount > 0) robotsScore += 2;
  } else {
    recommendations.push({
      priority: 'medium',
      category: 'crawler-policy',
      title: 'Publish /robots.txt with explicit AI crawler directives',
      action: 'Add /robots.txt explicitly specifying Allow rules for GPTBot, ClaudeBot, Google-Extended, PerplexityBot, and OAI-SearchBot.',
      potentialPoints: 15,
    });
  }

  if (blockedBots.length > 0) {
    recommendations.push({
      priority: 'medium',
      category: 'crawler-policy',
      title: `Review blocked AI crawlers (${blockedBots.join(', ')})`,
      action: `Your /robots.txt currently disallows ${blockedBots.join(', ')}. Allow search/answer bots if you want AI discovery traffic.`,
      potentialPoints: Math.min(10, blockedBots.length * 2),
    });
  }
  robotsScore = Math.min(15, robotsScore);

  // 5. Structured Data & OpenAPI/Swagger (max 15)
  let structuredApiScore = 0;
  if (audit.jsonLd.found) {
    structuredApiScore += audit.jsonLd.hasPrioritySchema ? 8 : 5;
  } else {
    recommendations.push({
      priority: 'medium',
      category: 'structured-data',
      title: 'Add JSON-LD structured data',
      action: 'Embed <script type="application/ld+json"> with SoftwareApplication, WebAPI, or Organization schema on landing pages.',
      potentialPoints: 8,
    });
  }

  if (audit.openApi.found) {
    structuredApiScore += 7;
  } else {
    recommendations.push({
      priority: 'medium',
      category: 'api-spec',
      title: 'Expose OpenAPI / Swagger specification',
      action: 'Serve /openapi.json (OpenAPI 3.1) describing machine-callable REST endpoints for code-generating agents.',
      potentialPoints: 7,
    });
  }
  structuredApiScore = Math.min(15, structuredApiScore);

  // 6. Interoperability Headers: CORS + x402 (max 10)
  let interopScore = 0;
  if (audit.cors.enabled) {
    interopScore += 5;
  } else {
    recommendations.push({
      priority: 'low',
      category: 'interoperability',
      title: 'Enable CORS on discovery & API endpoints',
      action: 'Return Access-Control-Allow-Origin: * on public /.well-known/*, /llms.txt, and /mcp metadata endpoints for browser-based agent runtimes.',
      potentialPoints: 5,
    });
  }

  if (audit.x402.detected) {
    interopScore += 5;
  } else {
    recommendations.push({
      priority: 'low',
      category: 'monetization',
      title: 'Consider x402 machine-to-machine payment headers',
      action: 'Support HTTP 402 Payment Required + PAYMENT-REQUIRED headers (or /.well-known/x402.json) to monetize autonomous AI agent traffic.',
      potentialPoints: 5,
    });
  }

  const agentReadinessScore = Math.max(
    0,
    Math.min(100, llmContextScore + mcpScore + agentCardsScore + robotsScore + structuredApiScore + interopScore),
  );

  const grade =
    agentReadinessScore >= 90
      ? 'A+'
      : agentReadinessScore >= 80
        ? 'A'
        : agentReadinessScore >= 65
          ? 'B'
          : agentReadinessScore >= 50
            ? 'C'
            : agentReadinessScore >= 30
              ? 'D'
              : 'F';

  const priorityRank = { high: 0, medium: 1, low: 2 };
  recommendations.sort(
    (a, b) => priorityRank[a.priority] - priorityRank[b.priority] || b.potentialPoints - a.potentialPoints,
  );

  return {
    agentReadinessScore,
    grade,
    breakdown: {
      llmContext: { score: llmContextScore, max: 20 },
      mcpDiscovery: { score: mcpScore, max: 20 },
      agentCards: { score: agentCardsScore, max: 20 },
      aiCrawlerPolicy: { score: robotsScore, max: 15 },
      structuredDataAndApi: { score: structuredApiScore, max: 15 },
      interoperabilityAndX402: { score: interopScore, max: 10 },
    },
    recommendations,
    allowedAiBotsCount: allowedBots.length,
    blockedAiBotsCount: blockedBots.length,
  };
}
