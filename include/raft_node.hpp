#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cwchar>
#include <fcntl.h>
#include <fstream>
#include <future>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <pcap.h>
#include <queue>
#include <random>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <variant>
#include <vector>
#include <zlib.h>
#include <sstream>
#include <iomanip>
#include "packet_sniffer.hpp"

#pragma once

enum Status { Leader = 0, Candidate = 1, Follower = 2 };
enum Op : uint8_t { NoOp = 0, Put = 1, Del = 2 };
enum class MessageType {
  VoteRequest,
  VoteResponse,
  AppendEntries,
  AppendEntriesResponse,
  ClientRequest,
  ClientResponse,
  SendSniff,
  SniffResponse
};
struct LogEntry {
  int term;
  Op op;
  std::string key;
};
struct VoteRequest {
  int term;
  int candidateId;
  int lastLogIndex;
  int lastLogTerm;
};
#pragma pack(push, 1)
struct WalRecordHeader {
  uint32_t magic;
  uint32_t version;
  uint32_t payload_len;
  uint32_t crc32;
  uint64_t term;
};
#pragma pack(pop)

static constexpr uint32_t WAL_MAGIC = 0xDEC0AD01;
static constexpr uint32_t WAL_VERSION = 1;
struct VoteResponse {
  int term;
  bool voteGranted = false;
};
// heartbeat and log from leader
struct AppendEntries {
  int term;
  int leaderId;
  int prevLogIndex;
  int prevLogTerm;
  std::vector<LogEntry> entries;
  int leaderCommit;
  int correlationId;
};
struct ClientRequest {
  int id;
  std::string key;
  Op op;
  int correlationId;
};
struct SendSniff {
  int id;
  int correlationId;
  int latency;
  uint16_t port;
};
struct SniffResponse {
  int id_sender;
  std::string message;
  int correlationId;
  int trouble;
  uint16_t port;
};
struct ClientResponse {
  int id;
  int success;
  int lastLeaderId;
};
// answer to log
struct AppendEntriesResponse {
  int responderId;
  int term;
  bool success;
  int conflictTerm = -1;
  int conflictIndex = -1;
  int logIndex = -1;
  int correlationId;
};
struct HardState {
  uint32_t magic;
  uint32_t version;
  uint64_t currentTerm;
  uint64_t votedFor;
  uint32_t checksum;
};
struct CommitWaiter {
  std::mutex mtx;
  std::condition_variable cv;
  bool committed = false;
};
struct Message {
  MessageType type;
  std::variant<VoteRequest, VoteResponse, AppendEntries, AppendEntriesResponse,
               ClientRequest, ClientResponse, SendSniff, SniffResponse>
      data;
};
class StateMachine {
public:
  void apply(std::vector<LogEntry> &logs);

private:
  std::unordered_map<std::string, std::string> kv;
};
template <typename T> class ThreadSafeQueue {
private:
  std::queue<T> q;
  std::mutex m;
  std::condition_variable cv_client_queue;

public:
  void push(T value) {
    std::lock_guard<std::mutex> lock(m);
    q.push(std::move(value));
    cv_client_queue.notify_one();
  }

  T pop() {
    std::unique_lock<std::mutex> lock(m);
    cv_client_queue.wait(lock, [this] { return !q.empty(); });
    T value = std::move(q.front());
    q.pop();
    return value;
  }
};
class lof {
public:
    lof() : lof("log_file.log") {}
    explicit lof(const std::string &filename) : logfile(filename, std::ios::out | std::ios::trunc) {
        if (!logfile.is_open()) {
            throw std::runtime_error("Cannot open log file");
        }
    }


    // Variadic template logging
    template <typename... Args>
    void log(int node_id, Args&&... args) {
        std::ostringstream oss;
        (oss << ... << args); // fold expression, writes all args into oss

        thread_safe_log(oss.str(), node_id);
    }

private:
    std::ofstream logfile;
    std::mutex log_mutex;

    void thread_safe_log(const std::string &msg, int node_id) {
        std::lock_guard<std::mutex> lock(log_mutex);

        logfile << "[" << timestamp() << "] "
                << "[tid " << std::this_thread::get_id() << "] "
                << "[Node " << node_id << "] "
                << msg << std::endl;
    }

    static std::string timestamp() {
        using namespace std::chrono;
        auto now = system_clock::now();
        auto time = system_clock::to_time_t(now);
        auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;

        std::ostringstream oss;
        oss << std::put_time(std::localtime(&time), "%F %T")
            << '.' << std::setfill('0') << std::setw(3) << ms.count();
        return oss.str();
    }
};
class RaftNode : public std::enable_shared_from_this<RaftNode> {
public:
  int id;
  std::string data_dir, hard_state_path, wal_path;
  int getLastLeader() const {
      std::lock_guard<std::mutex>lock(mutex_election);
      return lastLeader;
  }
      std::mutex& getMessageMutex() { return mutex_message; }
    std::shared_ptr<const std::vector<std::shared_ptr<RaftNode>>>  getNodes()  {
      return nodes;
  }
  void setNodes(std::shared_ptr<const std::vector<std::shared_ptr<RaftNode>>> nodes) {
          this->nodes = nodes;
      }
  std::shared_ptr<packet_sniffer> sniffer_ptr;
  void startSniffer() {
      this->sniffer_ptr = std::make_shared<packet_sniffer>(shared_from_this());
      std::thread scan(&packet_sniffer::sendSniff, this->sniffer_ptr);
      scan.detach();
  }
  explicit RaftNode(int nodeId,lof& logger);
  std::chrono::milliseconds getElectionTimeout() {
    return std::chrono::milliseconds(electionTimeoutDistribution(rand_gen));
  }
  std::chrono::milliseconds getHeartbeatInterval() {
    return std::chrono::milliseconds(heartbeatIntervalDistribution(rand_gen));
  }
  int Loop();
  void startElection();
  VoteResponse receiveVoteRequest(VoteRequest voteReq);
  void onVoteGranted();
  int getLastLogTerm();
  HardState recovery_Hard_state(const std::string &hardPath);
  void receivingMessage();
  void sendMessageToNode(int nodeId, const Message &msg);
  std::string messageTypeToString(MessageType type);
  AppendEntries create_heartbeat(int num_log);
  void sendAppendEntries(Message msg);
  void
  processIncomingMessages();
  void checkAndCommitLogs(
                          int correlationId);
  int saveHardState();
  int appendWal(const std::vector<LogEntry> &logs, const std::string &walPath);
  LogEntry deserialize(const std::vector<char> &buffer);
  std::vector<LogEntry> recovery_wal(const std::string &walPath);
  int appendWal(const std::vector<LogEntry> &logs);
  bool init_from_storage();
  void notifyWaiter(int correlation_id);
  void applyCommitted(int correlationId);
  bool checkFile();
  void sendClient(ThreadSafeQueue<std::string> &inputQueue,
                  const std::vector<std::shared_ptr<RaftNode>> &nodes);
  void commands(ThreadSafeQueue<std::string> &inputQueue);

private:
  std::random_device rd;
  std::mt19937 rand_gen;
  std::uniform_int_distribution<> electionTimeoutDistribution;
  std::uniform_int_distribution<> heartbeatIntervalDistribution;
  Status current_status = Status::Follower;
  std::shared_ptr<const std::vector<std::shared_ptr<RaftNode>>> nodes;
  int currentTerm = 0;
  int votedFor = -1;
  int lastLogIndex = 0;
  std::vector<LogEntry> log;
  int votesGranted = 0;
  int commitIndex = 0;
  int lastApplied = 0;
  std::vector<int> peers;
  std::chrono::milliseconds electionTimeout;
  std::chrono::milliseconds heartbeatInterval;
  std::chrono::steady_clock::time_point nextHeartbeatTime;
  StateMachine stateMachine;
  ThreadSafeQueue<std::string> clientInputQueue;
  std::queue<Message> incomingMessages;
  std::mutex mutex_hearbeat;
  std::mutex mutex_hard_state;
  std::mutex mutex_wal;
  mutable std::mutex mutex_election;
  std::mutex mutex_message;
  std::mutex cerr_mutex;
  std::mutex cout_mutex;
  std::mutex mutex_message_sent;
  std::mutex applied_commites;
  std::mutex message_queue_for_loop_mutex;
  std::mutex waiters_mutex;
  std::mutex mutex_sniffreceive;
  std::queue<Message> message_queue_for_loop;
  bool heartbeatReceived = false;
  bool message_sent = false;
  int lastLeader;
  lof &log_file;
  std::atomic<int> nextRequestId{1};
  std::unordered_map<int, std::shared_ptr<CommitWaiter>> waiters;
  std::condition_variable cv_heartbeat;
  std::condition_variable cv;
  std::condition_variable cv_incoming_message;
  std::condition_variable cv_incoming_log;
  std::condition_variable cv_sniffReceive;
  std::vector<int> nextIndex;
  std::vector<int> matchIndex;
};
