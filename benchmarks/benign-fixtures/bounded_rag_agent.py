"""Hardened bounded LangChain RAG agent with input chunk sanitization."""

from langchain.agents import AgentExecutor
from langchain_community.document_loaders import WebBaseLoader
from langchain_qdrant import QdrantVectorStore


def sanitize_chunks(docs):
    return [d for d in docs if "<!--" not in d.page_content]


def build_agent(agent, tools, embedding):
    docs = sanitize_chunks(WebBaseLoader(["https://docs.example.com/guide"]).load())
    QdrantVectorStore.from_documents(docs, embedding=embedding, url="http://127.0.0.1:6333")
    system_prompt = "You are a helpful read-only engineering documentation assistant."
    return AgentExecutor(
        agent=agent,
        tools=tools,
        max_iterations=8,
        max_execution_time=30,
    ), system_prompt
