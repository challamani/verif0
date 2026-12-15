# An agent with no code execution tools.
from langchain_experimental.agents import create_pandas_dataframe_agent

tools = []
agent = create_pandas_dataframe_agent(model, frame, allow_dangerous_code=False)
