import os

from captcha_solvers.none import NoOpSolver


def get_solver():
    solver_name = os.environ.get('CAPTCHA_SOLVER', 'none').lower()
    if solver_name == 'capsolver':
        from captcha_solvers.capsolver import CapSolverAdapter
        return CapSolverAdapter()
    elif solver_name == 'twocaptcha':
        from captcha_solvers.twocaptcha import TwoCaptchaAdapter
        return TwoCaptchaAdapter()
    else:
        return NoOpSolver()
