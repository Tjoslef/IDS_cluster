
#include "../include/raft_node.hpp"
#include <cstddef>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <mutex>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <vector>

void StateMachine::apply(std::vector<LogEntry> &logs) {
    for(auto &log:logs){
        switch (log.op) {
        case Op::Put: kv[log.key] = log.key; break;
        case Op::Del: kv.erase(log.key); break;
        case Op::NoOp: default: break;

        }
}
}
void packet_sniffer::sendSniff(){
    std::thread([self = shared_from_this()]{
            self->sniffer();
        }).detach();
    std::unique_lock<std::mutex>lock(sniff);
    cv_sniff.wait(lock,[this]{return ready;});
    lock.unlock();
    int latency_snap;
    {
        std::lock_guard<std::mutex>lock(mutex_packet);
        latency_snap = latency;
    }
    auto shared_node = this->node.lock();
    if (!shared_node) {
           std::cerr << "error: owner RaftNode no longer exists" << std::endl;
       }
    SendSniff send{};
    send.latency = latency_snap;
    send.id = shared_node->id;
    send.port = this->getPort();
    Message msg;
    msg.type = MessageType::SendSniff;
    msg.data = send;
    int leader = shared_node->getLastLeader();
    shared_node->sendMessageToNode(leader, msg);
}
void RaftNode::notifyWaiter(int correlation_id){
    std::shared_ptr<CommitWaiter> w;
    int snapshot_commit = 0;
    {
        std::lock_guard<std::mutex> lock(waiters_mutex);
        auto x = waiters.find(correlation_id);
        if(x != waiters.end()){
            w = x->second;
            waiters.erase(x);
        }
    }
    if(w){
        {
        std::lock_guard<std::mutex> lk(w->mtx);
               w->committed = true;
               snapshot_commit = 1;
        }
    if(snapshot_commit == 1){
        std::lock_guard<std::mutex> lock(cout_mutex);
        std::cout << "we have commit \n";
    }
    w->cv.notify_one();
    }
}
