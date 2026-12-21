package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 命令行版本的入口
func main() {
	initLocations()
	showMenu()
}

// 显示主菜单
func showMenu() {
	scanner := bufio.NewScanner(os.Stdin)

	for {
		fmt.Println("----------------------------------------")
		fmt.Println("1. IPV4 优选 (TLS)")
		fmt.Println("2. IPV4 优选 (非 TLS)")
		fmt.Println("3. IPV6 优选 (TLS)")
		fmt.Println("4. IPV6 优选 (非 TLS)")
		fmt.Println("5. 单 IP 测速 (TLS)")
		fmt.Println("6. 单 IP 测速 (非 TLS)")
		fmt.Println("7. 清空缓存")
		fmt.Println("8. 更新数据")
		fmt.Printf("9. 设置测速目标请求间隔（当前 %d 秒）\n", requests.interval/time.Second)
		fmt.Println("0. 退出")
		fmt.Print("请选择菜单 (默认 0): ")

		if !scanner.Scan() {
			break
		}
		input := strings.TrimSpace(scanner.Text())
		if input == "" {
			input = "0"
		}

		if input != "0" && input != "9" && input != "7" {
			if err := requests.begin(); err != nil {
				fmt.Println(err)
				continue
			}
		}
		switch input {
		case "0":
			fmt.Println("退出成功")
			return
		case "1":
			runIPSelector(scanner, 4, true)
		case "2":
			runIPSelector(scanner, 4, false)
		case "3":
			runIPSelector(scanner, 6, true)
		case "4":
			runIPSelector(scanner, 6, false)
		case "5":
			runSingleSpeedTest(scanner, true)
		case "6":
			runSingleSpeedTest(scanner, false)
		case "7":
			clearCache()
		case "8":
			updateData()
		case "9":
			fmt.Print("请输入间隔秒数（5 到 60，默认 10）: ")
			if !scanner.Scan() {
				return
			}
			seconds, err := strconv.Atoi(strings.TrimSpace(scanner.Text()))
			if err != nil || seconds < 5 || seconds > 60 {
				fmt.Println("输入无效，保留当前间隔")
				continue
			}
			requests.interval = time.Duration(seconds) * time.Second
		default:
			fmt.Println("无效输入，请重新选择")
		}
	}
}

// runIPSelector 运行 IP 优选流程
func runIPSelector(scanner *bufio.Scanner, ipType int, useTLS bool) {
	n, err := readNode(scanner, useTLS)
	if err != nil {
		fmt.Println(err)
		return
	}
	var bandwidth int
	var taskNum int

	fmt.Print("请设置期望的带宽大小 (默认最小 1，单位 Mbps): ")

	if scanner.Scan() {
		input := strings.TrimSpace(scanner.Text())
		if input == "" {
			bandwidth = 1
		} else {
			val, err := strconv.Atoi(input)
			if err != nil || val <= 0 {
				fmt.Println("输入无效，已使用默认值 1 Mbps")
				bandwidth = 1
			} else {
				bandwidth = val
			}
		}
	}

	fmt.Print("请设置 RTT 并发数 (默认 5，最大 100): ")
	if scanner.Scan() {
		input := strings.TrimSpace(scanner.Text())
		if input == "" {
			taskNum = 5
		} else {
			val, err := strconv.Atoi(input)
			if err != nil {
				fmt.Println("输入无效，已使用默认值 5")
				taskNum = 5
			} else if val <= 0 {
				fmt.Println("并发数不能为 0，自动设置为默认值")
				taskNum = 5
			} else {
				taskNum = val
			}
			if taskNum > 100 {
				fmt.Println("超过最大并发限制，自动设置为最大值")
				taskNum = 100
			}
		}
	}

	if taskNum == 0 || bandwidth == 0 {
		return
	}
	start := time.Now()
	best := cloudflareTest(ipType, useTLS, taskNum, bandwidth, n)
	if best.address == "" {
		return
	}
	if n != nil {
		fmt.Println("通过 VLESS + XHTTP + TLS 实测:", best.address)
	} else {
		fmt.Println("边缘测速结果（未验证代理）:", best.address)
	}
	if best.average*8 < float64(bandwidth) {
		fmt.Println("未达到设置的平均带宽", bandwidth, "Mbps")
	}
	best.show()
	fmt.Println("总计用时:", int(time.Since(start).Seconds()), "秒")
}

func proxyPorts(useTLS bool) []int {
	if useTLS {
		return []int{443, 2053, 2083, 2087, 2096, 8443}
	}
	return []int{80, 8080, 8880, 2052, 2082, 2086, 2095}
}

// 每轮只抽一次首测端口，确保 RTT 和下载测速使用同一端口。
func roundPorts(useTLS bool) []int {
	ports := proxyPorts(useTLS)
	i := nextRandomIntn(len(ports))
	ports[0], ports[i] = ports[i], ports[0]
	return ports
}

func endpoint(ip string, port int) string {
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

func bestPort(ip string, useTLS bool, target int, ports []int, measure func(string, int, bool) (speedResult, error)) (speedResult, bool) {
	var best speedResult
	for _, port := range ports {
		addr := endpoint(ip, port)
		fmt.Println("正在测试", addr)
		r, err := measure(ip, port, useTLS)
		if err != nil {
			var limited *rateLimit
			if errors.As(err, &limited) {
				fmt.Println(limited)
				if best.address != "" {
					fmt.Println("仅比较限流前已通过的端口，未完成全部测试。")
				}
				return best, false
			}
			fmt.Printf("%s 未通过，已完成 %d 次成功探测，%v\n", addr, r.successes, err)
			continue
		}
		r.show()
		if r.successes == attempts && r.average > best.average {
			best = r
		}
	}
	return best, best.average > 0 && best.average*8 >= float64(target)
}

func cloudflareTest(ipType int, useTLS bool, taskNum, bandwidth int, n *node) speedResult {
	downloadAllData()
	if requests.check() != nil {
		return speedResult{}
	}
	filename := dataPath("ips-v4.txt")
	if ipType == 6 {
		filename = dataPath("ips-v6.txt")
	}
	content, err := getFileContent(filename)
	if err != nil {
		fmt.Println("读取 IP 列表失败:", err)
		return speedResult{}
	}
	ipList := parseIPList(content)
	fmt.Printf("正在从 %d 个子网中随机生成 IP...\n", len(ipList))

	sampleSize := 100
	if len(ipList) < sampleSize {
		sampleSize = len(ipList)
	}

	for {
		var rttResults []RTTResult
		var ports []int
		for round := 0; round < 3; round++ {
			sampled := randomSample(ipList, sampleSize)

			var testIPs []string
			if ipType == 6 {
				testIPs = getRandomIPv6s(sampled)
			} else {
				testIPs = getRandomIPv4s(sampled)
			}

			ports = roundPorts(useTLS)
			fmt.Printf("已生成 %d 个测试 IP，本轮首测端口 %d，开始 RTT 测试...\n", len(testIPs), ports[0])

			if len(testIPs) == 0 {
				fmt.Println("无有效 IP，请更新地址库")
				return speedResult{}
			}
			rttResults = runRTTTest(testIPs, taskNum, useTLS, ports[0], n)
			if err := requests.check(); err != nil {
				fmt.Println(err)
				return speedResult{}
			}
			if len(rttResults) > 0 {
				break
			}
			fmt.Println("本轮没有 IP 通过入口检查。")
		}

		if len(rttResults) == 0 {
			fmt.Println("连续三轮检查失败，请确认网络、域名及证书。")
			return speedResult{}
		}
		fmt.Printf("本轮测速端口 %v\n", ports)
		for _, r := range rttResults {
			fmt.Printf("%s 往返延迟 %d 毫秒\n", endpoint(r.IP, ports[0]), r.LatencyMs)
		}

		// 速度测试
		for _, r := range rttResults {
			best, ok := bestPort(r.IP, useTLS, bandwidth, ports, n.measure)
			if requests.check() != nil {
				return best
			}
			if useTLS && best.average == 0 {
				fmt.Println("该 IP 没有通过验证的端口，请检查节点、测速目标及网络。")
				return speedResult{}
			}
			if useTLS || ok {
				return best
			}
		}
		fmt.Println("当前所有 IP 都未达到期望带宽，重新开始新一轮测试...")
	}
}

// randomSample 从列表中随机抽取 n 个元素
func randomSample(list []string, n int) []string {
	shuffled := make([]string, len(list))
	copy(shuffled, list)
	randomMu.Lock()
	randomGenerator.Shuffle(len(shuffled), func(i, j int) {
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	})
	randomMu.Unlock()
	if n > len(shuffled) {
		n = len(shuffled)
	}
	return shuffled[:n]
}

// RTTResult RTT 测试结果
type RTTResult struct {
	IP        string
	LatencyMs int
}

// runRTTTest 运行 RTT 测试（并发，带进度显示）
func runRTTTest(ipList []string, taskNum int, useTLS bool, port int, n *node) []RTTResult {
	if len(ipList) < taskNum {
		taskNum = len(ipList)
	}

	var wg sync.WaitGroup
	resultChan := make(chan RTTResult, len(ipList))
	thread := make(chan struct{}, taskNum)
	var count int
	var mu sync.Mutex
	total := len(ipList)

	for _, ip := range ipList {
		thread <- struct{}{}
		if requests.check() != nil {
			<-thread
			break
		}
		wg.Add(1)
		go func(ip string) {
			defer func() {
				<-thread
				defer wg.Done()
				mu.Lock()
				count++
				current := count
				mu.Unlock()
				if current%10 == 0 || current == total {
					fmt.Printf("RTT 测试进度: %d/%d\n", current, total)
				}
			}()

			avgMs := testRTT(ip, useTLS, port, n)
			if avgMs > 0 {
				resultChan <- RTTResult{IP: ip, LatencyMs: avgMs}
			}
		}(ip)
	}

	go func() {
		wg.Wait()
		close(resultChan)
	}()

	var results []RTTResult
	for r := range resultChan {
		results = append(results, r)
	}

	fmt.Printf("RTT 测试完成，%d/%d 个 IP 有效\n", len(results), total)
	return speedCandidates(results, useTLS)
}

func speedCandidates(results []RTTResult, useTLS bool) []RTTResult {
	sort.Slice(results, func(i, j int) bool {
		return results[i].LatencyMs < results[j].LatencyMs
	})
	limit := 10
	if useTLS {
		limit = 1
	}
	return results[:min(limit, len(results))]
}

func testRTT(ip string, useTLS bool, port int, n *node) int {
	var total time.Duration
	for range attempts {
		d, _, err := n.edgeProbe(endpoint(ip, port), useTLS)
		if err != nil {
			return 0
		}
		total += d
	}
	return max(1, int((total / attempts).Round(time.Millisecond).Milliseconds()))
}

// 固定 TCP 目标，使用真实节点的 SNI 和 Host 验证入口。此阶段不发送节点凭证。
func (n *node) edgeProbe(addr string, useTLS bool) (time.Duration, string, error) {
	if err := requests.check(); err != nil {
		return 0, "", err
	}
	server, host := "cloudflare.com", "cloudflare.com"
	if n != nil {
		server, host = n.server, n.host
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return 0, "", fmt.Errorf("TCP 连接失败")
	}
	defer conn.Close()
	d := time.Since(start)
	conn.SetDeadline(start.Add(4 * time.Second))
	if useTLS {
		secure := tls.Client(conn, &tls.Config{ServerName: server})
		if err := secure.Handshake(); err != nil {
			return 0, "", fmt.Errorf("入口 TLS 握手或证书验证失败")
		}
		conn = secure
	}
	req, err := http.NewRequest("GET", "https://"+host+"/cdn-cgi/trace", nil)
	if err != nil {
		return 0, "", fmt.Errorf("入口域名错误")
	}
	req.Close = true
	if err := req.Write(conn); err != nil {
		return 0, "", fmt.Errorf("入口请求失败")
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return 0, "", fmt.Errorf("入口未响应")
	}
	defer resp.Body.Close()
	if err := requests.onResponse(resp, "Cloudflare 入口"); err != nil {
		return 0, "", err
	}
	ray := resp.Header.Get("CF-Ray")
	if ray == "" {
		return 0, "", fmt.Errorf("入口响应缺少 CF-Ray")
	}
	return d, extractDataCenter(ray), nil
}

// extractDataCenter 从 CF-RAY 头提取三字码头
func extractDataCenter(cfRay string) string {
	if cfRay == "" {
		return ""
	}
	parts := strings.Split(cfRay, "-")
	if len(parts) < 2 {
		return ""
	}
	return strings.TrimSpace(parts[len(parts)-1])
}

// lookupDataCenter 查找数据中心名称
func lookupDataCenter(colo string) string {
	locationMu.RLock()
	loc := locationMap[colo]
	locationMu.RUnlock()

	if loc.City != "" {
		return loc.City
	}
	return colo
}

// runSingleSpeedTest 单 IP 测速
func runSingleSpeedTest(scanner *bufio.Scanner, useTLS bool) {

	fmt.Print("请输入需要测速的 IP: ")
	if !scanner.Scan() {
		return
	}
	ip := strings.TrimSpace(scanner.Text())

	defaultPort := proxyPorts(useTLS)[0]

	fmt.Printf("请输入需要测速的端口 (默认%d): ", defaultPort)
	var port int
	if scanner.Scan() {
		input := strings.TrimSpace(scanner.Text())
		if input == "" {
			port = defaultPort
		} else {
			val, err := strconv.Atoi(input)
			if err != nil || val <= 0 {
				fmt.Printf("输入无效，已使用默认端口 %d\n", defaultPort)
				port = defaultPort
			} else {
				port = val
			}
		}
	} else {
		port = defaultPort
	}

	if net.ParseIP(ip) == nil || port > 65535 {
		fmt.Println("IP 或端口无效")
		return
	}
	n, err := readNode(scanner, useTLS)
	if err != nil {
		fmt.Println(err)
		return
	}
	best, _ := bestPort(ip, useTLS, 0, []int{port}, n.measure)
	if n != nil && best.average > 0 {
		fmt.Println("通过 VLESS + XHTTP + TLS 实测:", best.address)
	}
}

// clearCache 清空缓存，删除所有数据文件，下次运行重新下载
func clearCache() {
	for _, f := range []string{"locations.json", "ips-v4.txt", "ips-v6.txt", "url.txt"} {
		os.Remove(dataPath(f))
	}
	fmt.Println("缓存已清空，下次操作会自动重新下载数据")
}

// updateData 重新下载所有数据
func updateData() {
	fmt.Println("正在重新下载数据...")
	for _, f := range []string{"locations.json", "ips-v4.txt", "ips-v6.txt", "url.txt"} {
		os.Remove(dataPath(f))
	}
	initLocations()
}

// ----------------------- 工具函数 -----------------------

var (
	dataDir         string
	randomMu        sync.Mutex
	randomGenerator = rand.New(rand.NewSource(time.Now().UnixNano()))
	locationMap     map[string]location
	locationMu      sync.RWMutex
	speedTestDomain string
	speedTestFile   string
)

type location struct {
	Iata   string  `json:"iata"`
	Lat    float64 `json:"lat"`
	Lon    float64 `json:"lon"`
	Cca2   string  `json:"cca2"`
	Region string  `json:"region"`
	City   string  `json:"city"`
}

func dataPath(name string) string {
	if dataDir == "" {
		return name
	}
	return filepath.Join(dataDir, name)
}

var downloadClient = &http.Client{Timeout: 30 * time.Second}

func getURLContent(targetURL string) (string, error) {
	if err := requests.check(); err != nil {
		return "", err
	}
	resp, err := downloadClient.Get(targetURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if err := requests.onResponse(resp, "地址库服务"); err != nil {
		return "", err
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func getFileContent(filename string) (string, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func saveToFile(filename, content string) error {
	dir := filepath.Dir(filename)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	return os.WriteFile(filename, []byte(content), 0644)
}

func parseIPList(content string) []string {
	scanner := bufio.NewScanner(strings.NewReader(content))
	var ipList []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			ipList = append(ipList, line)
		}
	}
	return ipList
}

func nextRandomIntn(n int) int {
	randomMu.Lock()
	defer randomMu.Unlock()
	return randomGenerator.Intn(n)
}

func getRandomIPv4s(ipList []string) []string {
	var randomIPs []string
	for _, subnet := range ipList {
		subnet = strings.TrimSpace(subnet)
		if subnet == "" {
			continue
		}
		if idx := strings.Index(subnet, "/"); idx >= 0 {
			subnet = subnet[:idx]
		}
		octets := strings.Split(subnet, ".")
		if len(octets) == 4 {
			octets[3] = fmt.Sprintf("%d", nextRandomIntn(256))
			randomIPs = append(randomIPs, strings.Join(octets, "."))
		}
	}
	return randomIPs
}

func getRandomIPv6s(ipList []string) []string {
	var randomIPs []string
	for _, subnet := range ipList {
		subnet = strings.TrimSpace(subnet)
		if subnet == "" {
			continue
		}
		if idx := strings.Index(subnet, "/"); idx >= 0 {
			subnet = subnet[:idx]
		}
		// 展开 :: 压缩，确保有 8 段
		if strings.Contains(subnet, "::") {
			parts := strings.Split(subnet, "::")
			left := strings.Split(parts[0], ":")
			var right []string
			if len(parts) > 1 && parts[1] != "" {
				right = strings.Split(parts[1], ":")
			}
			missing := 8 - len(left) - len(right)
			sections := left
			for range missing {
				sections = append(sections, "0")
			}
			sections = append(sections, right...)
			subnet = strings.Join(sections, ":")
		}
		sections := strings.Split(subnet, ":")
		if len(sections) >= 3 {
			sections = sections[:3]
			for i := 3; i < 8; i++ {
				sections = append(sections, fmt.Sprintf("%x", nextRandomIntn(65536)))
			}
			randomIPs = append(randomIPs, strings.Join(sections, ":"))
		}
	}
	return randomIPs
}

// downloadAllData 确保所有数据文件存在，缺失则自动下载
func downloadAllData() {
	urlFilename := dataPath("url.txt")
	if _, err := os.Stat(urlFilename); os.IsNotExist(err) {
		fmt.Println("本地", urlFilename, "不存在，正在下载...")
		content, err := getURLContent("https://www.baipiao.eu.org/cloudflare/url")
		if err != nil {
			fmt.Println("下载测速 URL 失败:", err)
			if requests.check() != nil {
				return
			}
		} else if err := saveToFile(urlFilename, content); err != nil {
			fmt.Println("保存测速 URL 失败:", err)
			return
		}
	}

	content, err := getFileContent(urlFilename)
	if err != nil {
		fmt.Println("读取测速 URL 失败:", err)
	}
	content = strings.TrimSpace(content)
	parts := strings.SplitN(content, "/", 2)
	if len(parts) == 2 {
		speedTestDomain = parts[0]
		speedTestFile = parts[1]
	} else {
		fmt.Println("测速 URL 格式异常")
	}

	for _, item := range []struct{ file, url string }{
		{"ips-v4.txt", "https://www.baipiao.eu.org/cloudflare/ips-v4"},
		{"ips-v6.txt", "https://www.baipiao.eu.org/cloudflare/ips-v6"},
	} {
		fp := dataPath(item.file)
		if _, err := os.Stat(fp); os.IsNotExist(err) {
			fmt.Println("本地", fp, "不存在，正在下载...")
			c, err := getURLContent(item.url)
			if err != nil {
				fmt.Println("下载 IP 列表失败:", err)
				if requests.check() != nil {
					return
				}
				continue
			}
			if err := saveToFile(fp, c); err != nil {
				fmt.Println("保存 IP 列表失败:", err)
				return
			}
		}
	}

	fp := dataPath("locations.json")
	if _, err := os.Stat(fp); os.IsNotExist(err) {
		fmt.Println("本地", fp, "不存在，正在下载...")
		body, err := getURLContent("https://www.baipiao.eu.org/cloudflare/locations")
		if err != nil {
			fmt.Println("获取位置信息失败:", err)
			return
		}
		if err := saveToFile(fp, body); err != nil {
			fmt.Println("保存位置信息失败:", err)
			return
		}
	}
}

// initLocations 初始化数据中心位置信息
func initLocations() {
	downloadAllData()

	fp := dataPath("locations.json")
	body, err := os.ReadFile(fp)
	if err != nil {
		fmt.Println("读取位置文件失败:", err)
		return
	}

	var locations []location
	if err := json.Unmarshal(body, &locations); err != nil {
		fmt.Println("解析位置信息 JSON 失败:", err)
		return
	}

	loadedMap := make(map[string]location)
	for _, loc := range locations {
		loadedMap[loc.Iata] = loc
	}

	locationMu.Lock()
	locationMap = loadedMap
	locationMu.Unlock()

	fmt.Printf("已加载 %d 个数据中心位置信息\n", len(loadedMap))
}
