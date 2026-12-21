import os
import shutil
import stat
import tempfile
import typing

import docker
from docker.models.containers import ExecResult

from attack_surface_approximation.arguments_fuzzing.arguments_types import (
    ArgumentsPair,
)
from attack_surface_approximation.configuration import Configuration
from commons.elf_utils import (
    UnsupportedArchitectureError,
    detect_binary_arch,
)


class RawQBDIAnalysisResult:
    bbs_count: int
    bbs_hash: int
    uses_file: bool
    exit_code: int

    def __init__(
        self, bbs_count: int, bbs_hash: int, uses_file: bool, exit_code: int
    ) -> None:
        self.bbs_count = bbs_count
        self.bbs_hash = bbs_hash
        self.uses_file = uses_file
        self.exit_code = exit_code


class QBDIAnalysisResult(RawQBDIAnalysisResult):
    uses_stdin: bool

    def __init__(
        self,
        bbs_count: int,
        bbs_hash: int,
        uses_file: bool,
        exit_code: int,
        uses_stdin: bool,
    ) -> None:
        super().__init__(bbs_count, bbs_hash, uses_file, exit_code)

        self.uses_stdin = uses_stdin


class QBDIAnalysis:
    __configuration: object = Configuration.QBDIAnalysis
    __docker_client: docker.client
    __container: docker.api.container
    executable_filename: str
    timeout: int
    architecture: str

    def __init__(self, executable_filename: str, timeout: int) -> None:
        self.__container = None
        self.__host_folder = None
        self.executable_filename = executable_filename
        self.timeout = timeout
        try:
            self.architecture = detect_binary_arch(executable_filename).value
        except UnsupportedArchitectureError:
            if "OPENCRS_TARGET_ARCH" not in os.environ:
                raise
            self.architecture = Configuration.Toolchain.TARGET_ARCH

        self.__docker_client = docker.from_env()
        self.__create_container()

    def __del__(self) -> None:
        if getattr(self, "_QBDIAnalysis__container", None) is not None:
            self.__container.remove(force=True)
        if getattr(self, "_QBDIAnalysis__host_folder", None) is not None:
            shutil.rmtree(self.__host_folder, ignore_errors=True)

    def __create_temporary_folder_structure(self) -> None:
        os.makedirs("/tmp/qbdi", exist_ok=True)
        self.__host_folder = tempfile.mkdtemp(
            prefix=f"{self.architecture}_", dir="/tmp/qbdi"
        )
        os.chmod(self.__host_folder, 0o755)
        self.__host_executable_folder = os.path.join(
            self.__host_folder, "target"
        )
        self.__host_executable = os.path.join(
            self.__host_executable_folder, "target"
        )
        self.__host_results_folder = os.path.join(
            self.__host_folder, "results"
        )
        os.makedirs(self.__host_executable_folder)
        os.makedirs(self.__host_results_folder)
        os.chmod(self.__host_results_folder, 0o777)
        shutil.copyfile(self.executable_filename, self.__host_executable)
        os.chmod(self.__host_executable, stat.S_IXUSR)

    def __create_container(self) -> None:
        self.__create_temporary_folder_structure()

        template = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "qbdi_analysis_scripts/qbdi_preload_template.c",
        )
        header = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "qbdi_analysis_scripts/utarray.h",
        )
        self.__container = self.__docker_client.containers.run(
            self.__configuration.image_tag(self.architecture),
            command="tail -f /dev/null",
            detach=True,
            tty=True,
            volumes={
                self.__host_executable_folder: {
                    "bind": self.__configuration.CONTAINER_EXECUTABLE_FOLDER,
                    "mode": "rw",
                },
                self.__host_results_folder: {
                    "bind": self.__configuration.CONTAINER_RESULTS_FOLDER,
                    "mode": "rw",
                },
                template: {
                    "bind": os.path.join(
                        self.__configuration.CONTAINER_SO_FOLDER,
                        "qbdi_preload_template.c",
                    ),
                    "mode": "rw",
                },
                header: {
                    "bind": os.path.join(
                        self.__configuration.CONTAINER_SO_FOLDER, "utarray.h"
                    ),
                    "mode": "rw",
                },
            },
        )

        self.__container.exec_run(
            f"sudo chmod 555 {self.__configuration.CONTAINER_EXECUTABLE}"
        )

        cmake_res = self.__container.exec_run(
            "cmake .",
            workdir=self.__configuration.CONTAINER_SO_FOLDER,
        )
        if cmake_res.exit_code != 0:
            raise RuntimeError(
                "cmake failed: "
                f"{cmake_res.output.decode('utf-8', errors='replace')}"
            )

        make_res = self.__container.exec_run(
            "make",
            workdir=self.__configuration.CONTAINER_SO_FOLDER,
        )
        if make_res.exit_code != 0:
            raise RuntimeError(
                "make failed: "
                f"{make_res.output.decode('utf-8', errors='replace')}"
            )

    def create_temp_file_inside_container(self) -> str:
        self.__container.exec_run(
            f"touch {self.__configuration.CONTAINER_TEMP_FILE}"
        )

        return self.__configuration.CONTAINER_TEMP_FILE

    def __build_and_run_analyze_command(
        self, argument: ArgumentsPair, timeout_retry: bool
    ) -> ExecResult:
        command = self.__build_analyze_command(argument, timeout_retry)

        return self.__container.exec_run(
            command,
            workdir="/home/docker",
        )

    def __build_analyze_command(
        self, argument: ArgumentsPair, timeout_retry: bool
    ) -> str:
        stringified_arguments = argument.to_str()
        stdin_avoidance_command = "echo '\n' |" if timeout_retry else ""

        return (
            f"timeout {self.timeout} sh -c "
            f"'{stdin_avoidance_command} LD_BIND_NOW=1 "
            "LD_PRELOAD=./libqbdi_tracer.so "
            f"{self.__configuration.CONTAINER_EXECUTABLE} "
            f"{stringified_arguments}'"
        )

    def __get_analysis_result_filename(self, argument: ArgumentsPair) -> str:
        argument_identifier = argument.to_hex_id()

        return os.path.join(self.__host_results_folder, argument_identifier)

    @staticmethod
    def __parse_raw_output(filename: str) -> typing.Tuple[int, int, int]:
        try:
            with open(filename, "r", encoding="utf-8") as qbdi_output:
                analysis = qbdi_output.read()

                info = analysis.split(" ")
                info = [int(e) for e in info]

                return tuple(info)
        except FileNotFoundError:
            return (None, None, None)

    def __run_analysis(
        self, argument: ArgumentsPair, timeout_retry: bool = False
    ) -> RawQBDIAnalysisResult:
        raw_result = self.__build_and_run_analyze_command(
            argument, timeout_retry
        )

        result_filename = self.__get_analysis_result_filename(argument)
        bbs_count, bbs_hash, uses_file = self.__parse_raw_output(
            result_filename
        )

        return RawQBDIAnalysisResult(
            bbs_count, bbs_hash, uses_file, raw_result.exit_code
        )

    def __detect_stdin_usage(
        self,
        argument: ArgumentsPair,
        raw_analysis: RawQBDIAnalysisResult,
        timeout_retry: bool,
    ) -> typing.Tuple[RawQBDIAnalysisResult, bool]:
        is_timeout = raw_analysis.exit_code == 124
        if not timeout_retry and is_timeout:
            retried = self.__run_analysis(argument, timeout_retry=True)
            return retried, retried.exit_code != 124
        return raw_analysis, timeout_retry and not is_timeout

    def analyze(
        self, argument: ArgumentsPair, timeout_retry: bool = False
    ) -> QBDIAnalysisResult:
        raw_analysis = self.__run_analysis(argument, timeout_retry)
        raw_analysis, uses_stdin = self.__detect_stdin_usage(
            argument,
            raw_analysis,
            timeout_retry,
        )

        return QBDIAnalysisResult(
            raw_analysis.bbs_count,
            raw_analysis.bbs_hash,
            raw_analysis.uses_file,
            raw_analysis.exit_code,
            uses_stdin,
        )
