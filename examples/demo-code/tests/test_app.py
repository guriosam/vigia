import subprocess


def test_shell(tmp):
    subprocess.call("rm -rf " + tmp, shell=True)
