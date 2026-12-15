# Intentionally insecure example; do not deploy.
from langchain_experimental.tools import PythonREPLTool
from langchain_experimental.agents import create_pandas_dataframe_agent
from langchain_community.tools import ShellTool

tools = [PythonREPLTool(), ShellTool()]
agent = create_pandas_dataframe_agent(model, frame, allow_dangerous_code=True)
