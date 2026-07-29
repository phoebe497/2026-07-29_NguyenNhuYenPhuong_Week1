# Scanner adapters

`score.py` hiện gọi trực tiếp model qua API OpenAI-compatible của 9Router.

Thư mục này dành cho adapter chuyển output của Alibaba OpenCodeReview hoặc
Vercel DeepSec về schema `normalized/predictions.jsonl`. Ground-truth scoring
không được phụ thuộc vào LLM judge.
