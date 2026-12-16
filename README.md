项目	说明
程序名	PacketCapture v7.0
抓包机制	 AF_PACKET  +  SOCK_RAW  +  ETH_P_ALL （链路层原始套接字）
过滤依据	目标进程在  /proc/<pid>/net/*  中的端口集合
输出格式	 .pcap （Wireshark 可打开）、 .txt （人类可读解析）、 _stats.txt （连接统计）
运行环境	Linux / Android（需 root， CAP_NET_RAW ）
默认目标	 com.levelinfinite.sgameGlobal.midaspay （可通过命令行参数覆盖）
