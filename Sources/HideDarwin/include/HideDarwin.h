#pragma once
#include <sys/types.h>

// Return owned descriptors, or -1 on failure. The caller closes each one.
int hide_open_utun(int channel);
int hide_utun_index(int fd);
int hide_send_packet_fd(int channel, int fd);
int hide_receive_packet_fd(int channel);
int hide_send_guard_fd(int channel, int fd);
int hide_receive_guard_fd(int channel);
int hide_send_pipe_fd(int channel, int fd);
int hide_receive_pipe_fd(int channel);
int hide_listen_guard(const char *path);
int hide_connect_guard(const char *path);
int hide_accept_guard(int listener, uid_t expected_uid);
