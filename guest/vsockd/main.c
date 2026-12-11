#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#if defined(__has_include) && __has_include(<linux/vm_sockets.h>)
#include <linux/vm_sockets.h>
#else
#ifndef AF_VSOCK
#define AF_VSOCK 40
#endif
#ifndef VMADDR_CID_ANY
#define VMADDR_CID_ANY 0xFFFFFFFFU
#endif
#ifndef VMADDR_CID_HOST
#define VMADDR_CID_HOST 2U
#endif
struct sockaddr_vm {
    sa_family_t svm_family;
    unsigned short svm_reserved1;
    unsigned int svm_port;
    unsigned int svm_cid;
    uint8_t svm_flags;
    unsigned char svm_zero[sizeof(struct sockaddr) -
                           sizeof(sa_family_t) -
                           sizeof(unsigned short) -
                           sizeof(unsigned int) -
                           sizeof(unsigned int) -
                           sizeof(uint8_t)];
};
#endif

#ifndef VMADDR_CID_HOST
#define VMADDR_CID_HOST 2U
#endif

#define EXEC_VSOCK_PORT 5000
#define PTY_VSOCK_PORT 5001
#define PROXY_PORT 8080
#define MAX_CMD_LEN 4096
#define IO_BUF_LEN 4096

static int write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static void relay_bidirectional(int fd_a, int fd_b, int timeout_ms, int stop_on_b_eof) {
    struct pollfd pfds[2];
    char buf[IO_BUF_LEN];
    int open_a = 1;
    int open_b = 1;

    while (open_a || open_b) {
        pfds[0].fd = open_a ? fd_a : -1;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = open_b ? fd_b : -1;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int rc = poll(pfds, 2, timeout_ms);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (rc == 0) {
            if (timeout_ms > 0) {
                break;
            }
            continue;
        }

        if (open_a && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = read(fd_a, buf, sizeof(buf));
            if (n <= 0) {
                open_a = 0;
                if (!stop_on_b_eof) {
                    shutdown(fd_b, SHUT_WR);
                }
            } else if (write_all(fd_b, buf, (size_t)n) < 0) {
                break;
            }
        }
        if (open_b && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = read(fd_b, buf, sizeof(buf));
            if (n <= 0) {
                open_b = 0;
                if (stop_on_b_eof) {
                    break;
                }
                shutdown(fd_a, SHUT_WR);
            } else if (write_all(fd_a, buf, (size_t)n) < 0) {
                break;
            }
        }
    }
}

static ssize_t read_command_line(int fd, char *cmd, size_t cap) {
    size_t total = 0;
    while (total < cap - 1) {
        char ch = 0;
        ssize_t n = read(fd, &ch, 1);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            break;
        }
        if (ch == '\n') {
            break;
        }
        if (ch != '\r') {
            cmd[total++] = ch;
        }
    }
    cmd[total] = '\0';
    return (ssize_t)total;
}

static void run_proxy_tunnel_server(void) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("proxy socket(AF_INET)");
        _exit(1);
    }

    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in laddr;
    memset(&laddr, 0, sizeof(laddr));
    laddr.sin_family = AF_INET;
    laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    laddr.sin_port = htons(PROXY_PORT);

    if (bind(srv, (struct sockaddr *)&laddr, sizeof(laddr)) < 0) {
        perror("proxy bind(127.0.0.1:8080)");
        close(srv);
        _exit(1);
    }
    if (listen(srv, 32) < 0) {
        perror("proxy listen");
        close(srv);
        _exit(1);
    }

    for (;;) {
        int cli = accept(srv, NULL, NULL);
        if (cli < 0) {
            continue;
        }

        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            int vs = socket(AF_VSOCK, SOCK_STREAM, 0);
            if (vs >= 0) {
                struct sockaddr_vm vaddr;
                memset(&vaddr, 0, sizeof(vaddr));
                vaddr.svm_family = AF_VSOCK;
                vaddr.svm_cid = VMADDR_CID_HOST;
                vaddr.svm_port = PROXY_PORT;

                if (connect(vs, (struct sockaddr *)&vaddr, sizeof(vaddr)) == 0) {
                    relay_bidirectional(cli, vs, 30000, 0);
                }
                close(vs);
            }
            close(cli);
            _exit(0);
        }
        close(cli);
    }
}

static void handle_pty_client(int cli_fd) {
    char cmd[MAX_CMD_LEN];
    ssize_t n = read_command_line(cli_fd, cmd, sizeof(cmd));
    if (n <= 0) {
        return;
    }

    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0) {
        const char *err = "guest-vsockd: posix_openpt failed\r\n";
        (void)write_all(cli_fd, err, strlen(err));
        return;
    }
    if (grantpt(master) < 0 || unlockpt(master) < 0) {
        close(master);
        return;
    }
    char *slave_name = ptsname(master);
    if (!slave_name) {
        close(master);
        return;
    }

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = 30;
    ws.ws_col = 120;
    (void)ioctl(master, TIOCSWINSZ, &ws);

    pid_t pid = fork();
    if (pid == 0) {
        close(cli_fd);
        close(master);
        if (setsid() < 0) {
            _exit(1);
        }
        int slave = open(slave_name, O_RDWR);
        if (slave < 0) {
            _exit(1);
        }
        (void)ioctl(slave, TIOCSCTTY, 0);
        dup2(slave, STDIN_FILENO);
        dup2(slave, STDOUT_FILENO);
        dup2(slave, STDERR_FILENO);
        if (slave > STDERR_FILENO) {
            close(slave);
        }
        setenv("TERM", "xterm-256color", 1);
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }

    if (pid > 0) {
        relay_bidirectional(cli_fd, master, -1, 1);
        (void)kill(pid, SIGHUP);
        (void)waitpid(pid, NULL, 0);
    }
    close(master);
}

static void run_pty_vsock_server(void) {
    signal(SIGCHLD, SIG_DFL);
    int srv = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("pty socket(AF_VSOCK)");
        _exit(1);
    }

    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_ANY;
    addr.svm_port = PTY_VSOCK_PORT;

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("pty bind(AF_VSOCK:5001)");
        close(srv);
        _exit(1);
    }
    if (listen(srv, 8) < 0) {
        perror("pty listen");
        close(srv);
        _exit(1);
    }

    for (;;) {
        int cli = accept(srv, NULL, NULL);
        if (cli < 0) {
            continue;
        }
        handle_pty_client(cli);
        close(cli);
    }
}

static void handle_exec_client(int fd) {
    char cmd[MAX_CMD_LEN];
    if (read_command_line(fd, cmd, sizeof(cmd)) <= 0) {
        return;
    }

    FILE *fp = popen(cmd, "r");
    if (!fp) {
        const char *err = "guest-vsockd: popen failed\n";
        (void)write_all(fd, err, strlen(err));
        return;
    }

    char out[IO_BUF_LEN];
    for (;;) {
        size_t n = fread(out, 1, sizeof(out), fp);
        if (n > 0) {
            if (write_all(fd, out, n) < 0) {
                break;
            }
        }
        if (n < sizeof(out)) {
            break;
        }
    }
    pclose(fp);
}

int main(void) {
    signal(SIGCHLD, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);

    // Child 1: 127.0.0.1:8080 -> AF_VSOCK (CID=2, port=8080) zero-trust egress tunnel.
    if (fork() == 0) {
        run_proxy_tunnel_server();
        _exit(0);
    }

    // Child 2: AF_VSOCK port 5001 interactive POSIX PTY server.
    if (fork() == 0) {
        run_pty_vsock_server();
        _exit(0);
    }

    // Main loop: AF_VSOCK port 5000 non-interactive command executor.
    int srv = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("socket(AF_VSOCK)");
        return 1;
    }

    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_ANY;
    addr.svm_port = EXEC_VSOCK_PORT;

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind(AF_VSOCK:5000)");
        close(srv);
        return 1;
    }
    if (listen(srv, 16) < 0) {
        perror("listen");
        close(srv);
        return 1;
    }

    for (;;) {
        int cli = accept(srv, NULL, NULL);
        if (cli < 0) {
            continue;
        }
        handle_exec_client(cli);
        close(cli);
    }
}
