"""Builds a wheel for one platform that works with any Python 3: the compiled Go library is loaded with ctypes."""

import os
import platform

from setuptools import setup
from setuptools.dist import Distribution

try:
    from setuptools.command.bdist_wheel import bdist_wheel  # setuptools >= 70.1
except ImportError:
    from wheel.bdist_wheel import bdist_wheel


class BinaryDistribution(Distribution):
    def has_ext_modules(self):
        return True


class Py3Wheel(bdist_wheel):
    def get_tag(self):
        plat = super().get_tag()[2]
        if plat.endswith("universal2"):  # a universal Python does not make the Go library universal
            plat = plat.replace("universal2", platform.machine())
        return "py3", "none", os.environ.get("PROMPTSCOPE_WHEEL_PLAT", plat)


setup(distclass=BinaryDistribution, cmdclass={"bdist_wheel": Py3Wheel})
