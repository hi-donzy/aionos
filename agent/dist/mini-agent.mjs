import { execSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

                    
             
             
                 
                      
    
 

                       
                                                 
                         
                        
                          
 

                                  
                   
               
                    
                              
                              
      
     
                               
 

const WORKSPACE = process.env.AGENT_WORKSPACE || "/workspace";
const API_BASE = (process.env.AGENT_API_BASE || "http://127.0.0.1:8080/https/api.openai.com").replace(/\/+$/, "");
const API_KEY = process.env.AGENT_API_KEY || "PHANTOM_LLM_KEY";
const MODEL = process.env.AGENT_MODEL || "gpt-4o-mini";
const MAX_TURNS = Number(process.env.AGENT_MAX_TURNS || "12");
const DEAD_ENDS = process.env.AGENT_DEAD_ENDS || "";

const SYSTEM_PROMPT = [
  "You are a minimal, disciplined software engineering agent running inside an isolated hardware MicroVM.",
  `Working directory: ${WORKSPACE}.`,
  "You have exactly four tools: read, write, edit, bash.",
  "Inspect before editing, make minimal targeted changes, verify with bash, then stop and summarize concisely.",
  "Do not rely on temporary files outside /workspace because temporary paths are stripped during clean-room verification.",
].join("\n");

const TOOLS = [
  {
    type: "function",
    function: {
      name: "read",
      description: "Read UTF-8 text from a file inside the workspace (optional 1-based line slice).",
      parameters: {
        type: "object",
        properties: {
          path: { type: "string" },
          start_line: { type: "integer" },
          end_line: { type: "integer" },
        },
        required: ["path"],
      },
    },
  },
  {
    type: "function",
    function: {
      name: "write",
      description: "Create or overwrite a file inside the workspace.",
      parameters: {
        type: "object",
        properties: {
          path: { type: "string" },
          content: { type: "string" },
        },
        required: ["path", "content"],
      },
    },
  },
  {
    type: "function",
    function: {
      name: "edit",
      description: "Replace one exact occurrence of old_text with new_text in a workspace file.",
      parameters: {
        type: "object",
        properties: {
          path: { type: "string" },
          old_text: { type: "string" },
          new_text: { type: "string" },
        },
        required: ["path", "old_text", "new_text"],
      },
    },
  },
  {
    type: "function",
    function: {
      name: "bash",
      description: "Run a shell command inside /workspace and return combined stdout/stderr.",
      parameters: {
        type: "object",
        properties: {
          command: { type: "string" },
        },
        required: ["command"],
      },
    },
  },
];

function safePath(relOrAbs        )         {
  const full = resolve(WORKSPACE, relOrAbs);
  if (full !== WORKSPACE && !full.startsWith(WORKSPACE + "/")) {
    throw new Error(`path escapes workspace: ${relOrAbs}`);
  }
  return full;
}

function runTool(name        , rawArgs        )         {
  let args                         ;
  try {
    args = JSON.parse(rawArgs || "{}");
  } catch (err) {
    return `error: invalid tool JSON arguments: ${(err         ).message}`;
  }

  try {
    switch (name) {
      case "read": {
        const p = safePath(String(args.path ?? ""));
        const lines = readFileSync(p, "utf8").split("\n");
        const start = Math.max(1, Number(args.start_line || 1));
        const end = Math.min(lines.length, Number(args.end_line || Math.min(lines.length, start + 199)));
        return lines
          .slice(start - 1, end)
          .map((l, i) => `${start + i}: ${l}`)
          .join("\n");
      }
      case "write": {
        const p = safePath(String(args.path ?? ""));
        mkdirSync(dirname(p), { recursive: true });
        const content = String(args.content ?? "");
        writeFileSync(p, content, "utf8");
        return `wrote ${content.length} bytes to ${args.path}`;
      }
      case "edit": {
        const p = safePath(String(args.path ?? ""));
        const oldText = String(args.old_text ?? "");
        const newText = String(args.new_text ?? "");
        const cur = readFileSync(p, "utf8");
        if (!cur.includes(oldText)) {
          return `error: old_text not found in ${args.path}`;
        }
        writeFileSync(p, cur.replace(oldText, newText), "utf8");
        return `edited ${args.path}`;
      }
      case "bash": {
        const command = String(args.command ?? "");
        try {
          const out = execSync(command, {
            cwd: WORKSPACE,
            encoding: "utf8",
            timeout: 30_000,
            stdio: ["ignore", "pipe", "pipe"],
          });
          return out.slice(0, 8000) || "(ok, no output)";
        } catch (err) {
          const e = err                                                                           ;
          return `exit=${e.status ?? 1}\n${(e.stdout || "") + (e.stderr || e.message || "")}`.slice(0, 8000);
        }
      }
      default:
        return `error: unknown tool ${name}`;
    }
  } catch (err) {
    return `error: ${(err         ).message}`;
  }
}

async function callModel(messages               )                                  {
  const endpoint = `${API_BASE}/v1/chat/completions`;
  const res = await fetch(endpoint, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${API_KEY}`,
    },
    body: JSON.stringify({
      model: MODEL,
      messages,
      tools: TOOLS,
      temperature: 0,
    }),
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`LLM HTTP ${res.status} from ${endpoint}: ${text.slice(0, 400)}`);
  }
  return JSON.parse(text)                          ;
}

async function main()                {
  const goal = process.argv.slice(2).join(" ").trim();
  if (!goal) {
    console.error("usage: mini-agent <task-goal>");
    process.exit(1);
  }

  let userPrompt = `Task goal:\n${goal}`;
  if (DEAD_ENDS.trim()) {
    userPrompt += `\n\nPrevious failed attempts (environment was rewound; do NOT repeat these mistakes):\n${DEAD_ENDS}`;
  }

  const messages                = [
    { role: "system", content: SYSTEM_PROMPT },
    { role: "user", content: userPrompt },
  ];

  for (let turn = 1; turn <= MAX_TURNS; turn++) {
    const resp = await callModel(messages);
    const msg = resp.choices?.[0]?.message;
    if (!msg) {
      throw new Error(`empty model response: ${JSON.stringify(resp)}`);
    }

    const toolCalls = msg.tool_calls ?? [];
    messages.push({
      role: "assistant",
      content: msg.content ?? null,
      ...(toolCalls.length > 0 ? { tool_calls: toolCalls } : {}),
    });

    if (toolCalls.length === 0) {
      console.log(`[mini-agent] Done in ${turn} turn(s): ${msg.content ?? ""}`);
      return;
    }

    for (const tc of toolCalls) {
      console.log(`[mini-agent] turn=${turn} tool=${tc.function.name}`);
      const result = runTool(tc.function.name, tc.function.arguments);
      messages.push({
        role: "tool",
        tool_call_id: tc.id,
        content: result,
      });
    }
  }

  console.error(`[mini-agent] reached max turns (${MAX_TURNS})`);
  process.exit(2);
}

main().catch((err) => {
  console.error(`[mini-agent] fatal: ${(err         ).message}`);
  process.exit(1);
});
