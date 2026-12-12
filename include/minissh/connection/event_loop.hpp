#pragma once

namespace minissh {

class TcpSocket;
class Transport;
class ChannelManager;

class EventLoop {
public:
    static void run(TcpSocket& sock, Transport& transport, ChannelManager& manager);
};

} // namespace minissh
