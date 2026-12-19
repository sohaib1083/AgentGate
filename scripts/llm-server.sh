#!/usr/bin/env bash
# Start a local OpenAI-compatible LLM endpoint for AgentGate's real-model agent (port 8091).
# Any OpenAI-compatible server works (llama.cpp, Ollama, vLLM). This script runs llama.cpp's
# llama-server in an ubuntu:24.04 container with the GPU passed through, which is how this
# laptop (Ubuntu 22.04, glibc 2.35) runs the official CUDA build.
#   MODEL=/path/to/model.gguf LLAMA_DIR=/path/to/llama-build scripts/llm-server.sh
set -euo pipefail
MODEL="${MODEL:-$HOME/Downloads/multi_purpose/Lumously-Vault/models/qwen3-4b-instruct-2507-q4_k_m.gguf}"
OCR="${OCR:-$HOME/Downloads/multi_purpose/new-tech/ocr-models}"
LLAMA_DIR="${LLAMA_DIR:-$OCR/tools/llama-b11398}"
NV="$HOME/.local/lib/python3.10/site-packages/nvidia"
PORT="${PORT:-8091}"
MDIR="$(dirname "$MODEL")"
exec docker run --rm --name agentgate-llm --network host --user "$(id -u):$(id -g)" -e HOME=/tmp \
  --device /dev/nvidia0 --device /dev/nvidiactl --device /dev/nvidia-uvm --device /dev/nvidia-uvm-tools \
  -v "$MDIR:$MDIR:ro" -v "$LLAMA_DIR:$LLAMA_DIR:ro" -v "$NV:/nv:ro" -v "$OCR/tools/hostdrv:/hostdrv:ro" \
  -v "$OCR/tools/nvcache:/nvcache" -e CUDA_CACHE_PATH=/nvcache \
  -e LD_LIBRARY_PATH="/hostdrv:/nv/cublas/lib:/nv/cuda_runtime/lib:/nv/cuda_nvrtc/lib:$LLAMA_DIR" \
  ubuntu:24.04 "$LLAMA_DIR/llama-server" -m "$MODEL" --host 127.0.0.1 --port "$PORT" \
  -ngl 99 -c 8192 -ctk q8_0 -ctv q8_0 -fa on --parallel 1 --jinja --alias qwen3-4b-instruct-2507
