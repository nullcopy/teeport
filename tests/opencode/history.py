"""Synthetic common-LLM inputs; no saved conversations or provider traffic."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def render():
    model = {
        "id": "REVIEWED_ROUTE_ALIAS",
        "provider": "teeport",
        "route": {"endpoint": {"baseURL": "http://127.0.0.1:8787/v1"}},
        "compatibility": {"reasoningField": "reasoning_content", "requireReasoning": False},
    }
    user = {"role": "user", "content": [{"type": "text", "text": "Synthetic task"}]}

    def call(n):
        return {"role": "assistant", "content": [
            {"type": "tool-call", "id": f"call_tp_{n:032x}", "name": "read",
             "input": {"path": f"fixture-{n}.txt"}}]}

    def result(n):
        return {"role": "tool", "content": [
            {"id": f"call_tp_{n:032x}", "result": {"type": "content", "value": [
                {"type": "text", "text": f"Synthetic result {n}"}]}}]}

    messages = [user]
    histories = {"initial": messages.copy()}
    for n in range(1, 4):
        messages += [call(n), result(n)]
        histories[f"serial_round_{n}"] = messages.copy()
    histories["parallel"] = [user, {"role": "assistant", "content": call(1)["content"] + call(2)["content"]},
                             {"role": "tool", "content": result(1)["content"] + result(2)["content"]}]
    histories["orphan"] = [result(1), user]
    histories["pending"] = [user, call(1)]
    histories["interposed"] = [user, call(1), user, result(1)]
    histories["reasoning"] = [user, {"role": "assistant", "content": [
        {"type": "reasoning", "text": "Synthetic reasoning"},
        {"type": "text", "text": "Synthetic answer"}]}]
    histories["late_system"] = [user, {"role": "system", "content": [
        {"type": "text", "text": "Synthetic <update>"}]}]
    return {name: {"model": model, "system": [{"type": "text", "text": "Synthetic system"}],
                   "messages": history} for name, history in histories.items()}


if __name__ == "__main__":
    (HERE / "history-inputs.json").write_text(json.dumps(render(), indent=2) + "\n")
