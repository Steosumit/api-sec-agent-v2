# Overview

As always it documents what I learned through the building process

---

# Format

_idea_ : _explanation_

## HAR Format

HTTP Archive is a file that stores extensive logging about a web browser's interection

Example:

```json
{
  "log": {
    "version": "1.2",
    "creator": {
      "name": "Playwright",
      "version": "1.49.0"
    },
    "pages": [
      {
        "startedDateTime": "2026-05-27T16:45:00.123Z",
        "id": "page_0",
        "title": "Dashboard",
        "pageTimings": {
          "onContentLoad": 450,
          "onLoad": 820
        }
      }
    ],
    "entries": [
      {
        "pageref": "page_0",
        "startedDateTime": "2026-05-27T16:45:01.500Z",
        "time": 120,
        "request": {
          "method": "POST",
          "url": "https://api.target-app.local/v1/users/profile/update",
          "httpVersion": "HTTP/2",
          "cookies": [],
          "headers": [
            { "name": "Host", "value": "api.target-app.local" },
            { "name": "Authorization", "value": "Bearer eyJhbGciOiJIUzI1NiIsIn..." },
            { "name": "Content-Type", "value": "application/json" }
          ],
          "queryString": [],
          "headersSize": 280,
          "bodySize": 54,
          "postData": {
            "mimeType": "application/json",
            "text": "{\"username\":\"dummy_user\",\"bio\":\"Testing CrewAI Agent\"}"
          }
        },
        "response": {
          "status": 200,
          "statusText": "OK",
          "httpVersion": "HTTP/2",
          "cookies": [],
          "headers": [
            { "name": "Content-Type", "value": "application/json; charset=utf-8" },
            { "name": "X-Powered-By", "value": "Express" }
          ],
          "content": {
            "size": 78,
            "mimeType": "application/json",
            "text": "{\"status\":\"success\",\"updatedAt\":\"2026-05-27T16:45:01.610Z\",\"role\":\"user\"}"
          },
          "redirectURL": "",
          "headersSize": 150,
          "bodySize": 78
        },
        "cache": {},
        "timings": {
          "blocked": 0,
          "dns": 2,
          "connect": 15,
          "ssl": 10,
          "send": 1,
          "wait": 90,
          "receive": 2
        }
      }
    ]
  }
}
```

## MCP tool call integration issue

So I faced a major issue to integrate gemma4 tool calls with crewai. They are not compatible. So, I build a intermediate layer of native tool that internally calls playwright mcp server tools using BaseTool. But it is not working as expected as the LLM is not getting proper access to all the tools. I have to manually write or generate custom tooling codes that is not scalable. So I have decided to change to qwen-2.5-coder 14B for native support with playwright mcp server. Let us see...

## Knowing the working of the MCP server vs Prompt Engineering

Understanding the working of a MCP server is prime in prompt engineering the agent prompt for reliable execution

## Local model vs Open Source Large Models

Local models struggled to generate proper tool calls but open source models within opencode where 100% efficient in the same task. So, we either need fine tuning or use large models

## Multi Step Reasoning issue and migration

Moving to langGraph and Browser-Use setup as crewai executor is not suitable for multi step reasoning tasks

```

| Approach                  | Complexity    | Migration Effort | Reliability | Debuggability |
|---------------------------|--------------|------------------|-------------|---------------|
| Hybrid (3 frameworks)     | 🔴 Very High | 🔴 High          | 🟡 Uncertain | 🔴 Very Hard |
| Browser-Use Only          | 🟢 Low       | 🟢 Low           | 🟢 High      | 🟢 Easy      |
| LangGraph + Browser-Use   | 🟡 Medium    | 🟡 Medium        | 🟢 High      | 🟢 Easy      |
| CrewAI Fixed              | 🟢 Low       | 🟢 Low           | 🟡 Medium    | 🟡 Medium    |

```

## Started using yaml for prompt engineering template

Yes, YAML is better for prompt engineering. Here's why:
- Structured
- Edit without code touching
- Non devs can edit it easily
- Can add new fields as it scales