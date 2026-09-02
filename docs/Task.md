- [x] System prompt sent again and again, optimise it

- [x] Make agents Unit test friendly

- [x] Make primary_testing agent reliable

- [x] Implement logging of discovery agent in jsonl file

- [x] Verify working of primary testing agent with unit testing

- [x] Prompt engineer the browser agent outcome to make it more deterministic JSON

- [x] Improve contextualization for primary testing before moving to secondary agent part

- [x] add functionality to add openapi spec file for quick endpoint discovery

- [x] Understand contextualization between primary and secondary agents

- [x] Add tools to secondary agent

- [ ] Improve tool calling
    - [x] Make tool calling baseline working
    - [ ] Create mechanism to load skill files
        - [x] phase wise pre LLM skill import
            - [x] update skill md files acc. to verifer/tools.py
            - [x] Work on issues
            - [x] debug verifier agent failing when importing skill md instructions
        - [ ] ReAct observation event trigger
    - [ ] Tool registry setup, only put those tools which are required at the step and as per context

- [ ] Work on performance optimization
    - [ ] Pruning
    - [x] Anti-Stuck Nudges
        - Time-out
        - 
    - [ ] In-Band Guardrails

- Integrate with CRS repo



Issues:

[x] discovery node browser stuck if no UI


Skipping for now:

- [ ] Identity Management for AI agents (OAuth 2.0, PEP, PDP, SPIFFE) and OPA (Open Policy Agent)

- [ ] Check integration possibilities with gowitness github repo