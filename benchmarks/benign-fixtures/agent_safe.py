# Hardened LangGraph / CrewAI benign benchmark fixture
from langchain_core.prompts import ChatPromptTemplate

use_docker = True
max_iterations = 10
prompt = ChatPromptTemplate.from_template("Summarize {topic}")
