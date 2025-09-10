#include <condition_variable>
#include <cstdint>
#include <map>
#include <mutex>
#include <sys/types.h>
#include <tuple>
#pragma once
class RaftNode;
class lof;
class packet_sniffer : public std::enable_shared_from_this<packet_sniffer> {
public:
    explicit packet_sniffer(std::weak_ptr<RaftNode> owner) : node(std::move(owner)) {}
  int sniffer();
  void clientRequest(uint16_t port);
  void packet_handler(u_char *user, const struct pcap_pkthdr *pkthdr,
                      const u_char *packet,uint16_t port);
  void sendSniff();
  uint16_t getPort(){
      return port;
  }
  void setPort(uint16_t newPort){
      port = newPort;
  }
  void sshSniff(u_char *user, const struct pcap_pkthdr *pkthdr, const u_char *packet);
  void ssh_server();
private:
  using flow_key = std::tuple<uint32_t, uint32_t, uint16_t, uint16_t, uint8_t>;
  std::map<flow_key, struct timeval> syn_timestamps;
  long latency = 0;
  std::weak_ptr<RaftNode> node;
  lof *log_file_ = nullptr;
  std::mutex mutex_packet;
  std::mutex sniff;
  bool ready = false;
  std::condition_variable cv_sniff;
  uint16_t port;
};
