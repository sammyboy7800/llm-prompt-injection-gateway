from fastapi import FastAPI

app = FastAPI(title="Mock LLM")

@app.post("/v1/chat/completions")
async def chat(req: dict):
    return {
        "id": "chatcmpl-mock",
        "object": "chat.completion",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": "MOCK LLM: I received your prompt."},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }
