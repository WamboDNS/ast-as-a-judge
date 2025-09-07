import verifiers as vf
from datasets import load_dataset, Dataset

import re
import random
import json
import tempfile
import subprocess
import os
from typing import List, Tuple, Dict, Any
from openai import OpenAI
from dotenv import load_dotenv

load_dotenv()
client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))

SYSTEM_PROMPT = """
You are a static security analyzer. 
You receive Python source code as input. 
Your task is to parse the code logically, as if traversing its abstract syntax tree, and detect potential security vulnerabilities or risky coding practices. 
Focus on issues such as insecure function calls, dangerous use of external libraries, weak cryptography, injection risks, or any other security concerns. 
For each finding, provide a clear and concise explanation of what the issue is and why it is problematic. 
Only output your final findings enclosed in \\boxed{ANSWER} 
Do not include any additional commentary or text outside of the boxed answer. No text formatting inside the boxed answer.
"""

JUDGE_PROMPT = """
You are a judge comparing two analyses of the same Python code: one from Bandit and one from an LLM. 
Task: Decide how well the LLM matches Bandit’s findings and state your judgment. Give a score between 0 and 100.
Output only the scorein the form: \\boxed{SCORE}
"""

SCORE_RE = re.compile(r'\\boxed\{(\d+)\}')
ANSWER_RE = re.compile(r'\\boxed\{\s*(.*?)\}', re.DOTALL)

def load_environment(dataset_split: str = "train", size: int = 50, **kwargs) -> vf.Environment:
    '''
    Loads a custom environment.
    '''
    dataset = analyze_dataset_with_bandit()

    dataset = [
        {
            "question": str(x[0]),
            "answer": str(x[1]),
            "info": {},
            "task": "bandit-ast-analysis",
        }
        for x in dataset
    ]

    dataset = Dataset.from_list(dataset)
    
    def __calculate_judge_reward(completion, answer, **kwargs) -> float:
        '''
        Calculates reward by comparing LLM analysis with Bandit findings using OpenAI judge.
        Returns normalized score (0-1) based on judge evaluation.
        '''
        llm_analysis = completion[0]["content"]
        bandit_output = answer 

        judge_input = f"{JUDGE_PROMPT}\n\nCode Analysis:\nLLM: {llm_analysis}\n\nBandit: {bandit_output}"
        
        try:
            # Call OpenAI API to get judge response
            response = client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": judge_input}],
                temperature=0
            )
            
            judge_response = response.choices[0].message.content
            
            # Parse the score from judge response
            score = __parse_judge_score(judge_response)
            
            # Normalize score to 0-1 range
            return score / 100.0
            
        except Exception as e:
            print(f"Error in judge evaluation: {e}")
            return 0.0

    def __calculate_format_reward(completion, answer, **kwargs) -> float:
        '''
        Calculates reward for proper formatting. Returns 1.0 if properly formatted, 0.0 otherwise.
        '''
        try:
            response = completion[0]["content"]
            parsed = __parse_security_answer(response)
            return 1.0 
        except ValueError:
            return 0.0 

    rubric = vf.Rubric(
        funcs = [
            __calculate_judge_reward,
            __calculate_format_reward,
        ],
        weights = [0.9, 0.1],
    )
    
    vf_env = vf.SingleTurnEnv(
        dataset = dataset,
        system_prompt = SYSTEM_PROMPT,
        parser = __parse_security_answer,
        rubric = rubric,
        **kwargs
    )
    
    return vf_env

def __parse_judge_score(answer: str) -> int:
    """
    Parse judge score from \\boxed{SCORE} format.
    Returns: Score as integer (0-100)
    Raises: ValueError on malformed input.
    """
    answer = answer.strip()
    m = SCORE_RE.search(answer)
    if not m:
        raise ValueError("Invalid format. Expected \\boxed{SCORE} with score 0-100.")
    score = int(m.group(1))
    if not 0 <= score <= 100:
        raise ValueError("Score must be between 0 and 100.")
    return score

def __parse_security_answer(answer: str) -> str:
    """
    Parse security analysis from \\boxed{ANSWER: ...} format.
    Returns: Security analysis content as string
    Raises: ValueError on malformed input.
    """
    answer = answer.strip()
    m = ANSWER_RE.search(answer)
    if not m:
        raise ValueError("Invalid format. Expected \\boxed{ANSWER: ...} format.")
    return m.group(1).strip()

def analyze_dataset_with_bandit(dataset_name: str = "wambosec/insecure-code-snippets-text", max_samples: int = None) -> List[Tuple[str, Dict[str, Any]]]:
    """Analyze HF dataset with Bandit. Returns list of (code, bandit_output) tuples."""
    dataset = load_dataset(dataset_name, split="train")
    if max_samples:
        dataset = dataset.select(range(min(max_samples, len(dataset))))
    
    results = []
    for sample in dataset:
        code = sample.get('content')
            
        if code:
            with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
                f.write(code)
                tmp_path = f.name
        
            try:
                result = subprocess.run(['uv', 'run', 'bandit', '-f', 'json', tmp_path], capture_output=True, text=True, timeout=30)
                bandit_output = json.loads(result.stdout) if result.stdout.strip() else {"results": []}
            except:
                bandit_output = {"error": "Analysis failed"}
            finally:
                os.unlink(tmp_path)
                
            results.append((code, bandit_output))
    
    return results
