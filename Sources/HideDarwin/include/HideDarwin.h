#pragma once

// Return owned descriptors, or -1 on failure. The caller closes each one.
int hide_open_utun(int channel);
int hide_utun_index(int fd);
int hide_send_packet_fd(int channel, int fd);
int hide_receive_packet_fd(int channel);
