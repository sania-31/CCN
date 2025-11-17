from flask import Flask, render_template, jsonify
import time
from solvers.local_search import solve_hill_climbing
from solvers.csp_solver import solve_csp

app = Flask(__name__)

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/run_algorithms')
def run_algorithms():
    # Run Local Search (Hill Climbing)
    start = time.time()
    local_solution, local_iters = solve_hill_climbing()
    local_time = round((time.time() - start) * 1000, 2)  # ms

    # Run CSP Backtracking
    start = time.time()
    csp_solution, csp_iters = solve_csp()
    csp_time = round((time.time() - start) * 1000, 2)  # ms

    result = {
        "local": {
            "solution": local_solution,
            "iterations": local_iters,
            "time": local_time
        },
        "csp": {
            "solution": csp_solution,
            "iterations": csp_iters,
            "time": csp_time
        }
    }
    return jsonify(result)

if __name__ == '__main__':
    app.run(debug=True)
