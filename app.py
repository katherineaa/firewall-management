import json
import pandas as pd
from dataclasses import dataclass, asdict, field
from typing import List, Dict, Optional
from enum import Enum
import uuid
from datetime import datetime


class Protocol(Enum):
    TCP = "tcp"
    UDP = "udp"
    HTTP = "http"
    HTTPS = "https"
    ANY = "any"


class Direction(Enum):
    INBOUND = "inbound"
    OUTBOUND = "outbound"
    BIDIRECTIONAL = "bidirectional"


@dataclass
class NetworkComponent:
    id: str
    name: str
    component_type: str
    description: str = ""
    inbound_ip: str = ""
    inbound_port: Optional[int] = None
    outbound_ip: str = ""
    outbound_port: Optional[int] = None
    protocol: Protocol = Protocol.TCP
    tags: List[str] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())


@dataclass
class FirewallLink:
    id: str
    name: str
    description: str
    components: List[NetworkComponent]
    purpose: str
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now().isoformat())


class FirewallChainManager:
    def __init__(self, storage_file: str = "firewall_chains.json"):
        self.storage_file = storage_file
        self.chains: Dict[str, FirewallLink] = {}
        self.component_templates = self._load_component_templates()
        self.load_data()

    def _load_component_templates(self) -> Dict[str, Dict]:
        """加载预定义的网络组件模板"""
        return {
            "public_ip": {
                "name": "公网IP",
                "type": "public_ip",
                "description": "公共网络IP地址"
            },
            "f5_load_balancer": {
                "name": "F5负载均衡器",
                "type": "load_balancer",
                "description": "F5负载均衡设备"
            },
            "slb": {
                "name": "SLB负载均衡",
                "type": "load_balancer",
                "description": "软件负载均衡器"
            },
            "nginx": {
                "name": "Nginx反向代理",
                "type": "reverse_proxy",
                "description": "Nginx Web服务器和反向代理"
            },
            "application_cluster": {
                "name": "应用集群",
                "type": "application",
                "description": "后端应用服务器集群"
            },
            "database": {
                "name": "数据库",
                "type": "database",
                "description": "数据库服务器"
            },
            "firewall": {
                "name": "防火墙",
                "type": "firewall",
                "description": "网络防火墙设备"
            },
            "vpn": {
                "name": "VPN网关",
                "type": "vpn",
                "description": "虚拟专用网络网关"
            },
            "api_gateway": {
                "name": "API网关",
                "type": "gateway",
                "description": "API网关服务"
            }
        }

    def create_component(self,
                         name: str,
                         component_type: str,
                         inbound_ip: str = "",
                         inbound_port: Optional[int] = None,
                         outbound_ip: str = "",
                         outbound_port: Optional[int] = None,
                         protocol: Protocol = Protocol.TCP,
                         description: str = "",
                         tags: List[str] = None) -> NetworkComponent:
        """创建网络组件"""
        if tags is None:
            tags = []

        # 如果使用模板，应用模板的默认值
        if component_type in self.component_templates:
            template = self.component_templates[component_type]
            if not description:
                description = template["description"]

        return NetworkComponent(
            id=str(uuid.uuid4()),
            name=name,
            component_type=component_type,
            description=description,
            inbound_ip=inbound_ip,
            inbound_port=inbound_port,
            outbound_ip=outbound_ip,
            outbound_port=outbound_port,
            protocol=protocol,
            tags=tags
        )

    def create_chain(self, name: str, description: str, purpose: str) -> FirewallLink:
        """创建防火墙链路"""
        chain = FirewallLink(
            id=str(uuid.uuid4()),
            name=name,
            description=description,
            purpose=purpose,
            components=[]
        )
        self.chains[chain.id] = chain
        self.save_data()
        return chain

    def add_component_to_chain(self, chain_id: str, component: NetworkComponent) -> bool:
        """添加组件到链路"""
        if chain_id not in self.chains:
            return False

        self.chains[chain_id].components.append(component)
        self.chains[chain_id].updated_at = datetime.now().isoformat()
        self.save_data()
        return True

    def remove_component_from_chain(self, chain_id: str, component_id: str) -> bool:
        """从链路中移除组件"""
        if chain_id not in self.chains:
            return False

        chain = self.chains[chain_id]
        chain.components = [comp for comp in chain.components if comp.id != component_id]
        chain.updated_at = datetime.now().isoformat()
        self.save_data()
        return True

    def get_chain_mapping_table(self, chain_id: str) -> pd.DataFrame:
        """生成链路的完整映射关系表"""
        if chain_id not in self.chains:
            return pd.DataFrame()

        chain = self.chains[chain_id]
        rows = []

        for i, component in enumerate(chain.components):
            # 当前组件的入向信息
            source_component = "外部" if i == 0 else chain.components[i - 1].name
            source_ip = component.inbound_ip
            source_port = component.inbound_port

            # 当前组件的出向信息
            target_component = "终端" if i == len(chain.components) - 1 else chain.components[i + 1].name
            target_ip = component.outbound_ip
            target_port = component.outbound_port

            rows.append({
                "链路名称": chain.name,
                "序号": i + 1,
                "组件名称": component.name,
                "组件类型": component.component_type,
                "源组件": source_component,
                "源IP": source_ip or "N/A",
                "源端口": source_port or "N/A",
                "目标组件": target_component,
                "目标IP": target_ip or "N/A",
                "目标端口": target_port or "N/A",
                "协议": component.protocol.value,
                "用途": chain.purpose,
                "描述": component.description
            })

        return pd.DataFrame(rows)

    def export_to_excel(self, chain_id: str, filename: str = None) -> str:
        """导出链路映射表到Excel"""
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"firewall_chain_{chain_id}_{timestamp}.xlsx"

        df = self.get_chain_mapping_table(chain_id)
        if df.empty:
            return ""

        with pd.ExcelWriter(filename, engine='openpyxl') as writer:
            df.to_excel(writer, sheet_name='防火墙链路映射', index=False)

            # 自动调整列宽
            worksheet = writer.sheets['防火墙链路映射']
            for column in worksheet.columns:
                max_length = 0
                column_letter = column[0].column_letter
                for cell in column:
                    try:
                        if len(str(cell.value)) > max_length:
                            max_length = len(str(cell.value))
                    except:
                        pass
                adjusted_width = (max_length + 2)
                worksheet.column_dimensions[column_letter].width = adjusted_width

        return filename

    def export_all_chains_to_excel(self, filename: str = None) -> str:
        """导出所有链路到Excel"""
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"all_firewall_chains_{timestamp}.xlsx"

        with pd.ExcelWriter(filename, engine='openpyxl') as writer:
            for chain_id, chain in self.chains.items():
                df = self.get_chain_mapping_table(chain_id)
                if not df.empty:
                    # 清理sheet名称中的非法字符
                    sheet_name = chain.name[:31].replace('/', '').replace('\\', '').replace('?', '').replace('*',
                                                                                                             '').replace(
                        '[', '').replace(']', '')
                    df.to_excel(writer, sheet_name=sheet_name, index=False)

                    # 自动调整列宽
                    worksheet = writer.sheets[sheet_name]
                    for column in worksheet.columns:
                        max_length = 0
                        column_letter = column[0].column_letter
                        for cell in column:
                            try:
                                if len(str(cell.value)) > max_length:
                                    max_length = len(str(cell.value))
                            except:
                                pass
                        adjusted_width = (max_length + 2)
                        worksheet.column_dimensions[column_letter].width = adjusted_width

        return filename

    def save_data(self):
        """保存数据到文件"""
        data = {
            "chains": {
                chain_id: {
                    "id": chain.id,
                    "name": chain.name,
                    "description": chain.description,
                    "purpose": chain.purpose,
                    "components": [asdict(comp) for comp in chain.components],
                    "created_at": chain.created_at,
                    "updated_at": chain.updated_at
                }
                for chain_id, chain in self.chains.items()
            }
        }

        try:
            with open(self.storage_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"保存数据失败: {e}")

    def load_data(self):
        """从文件加载数据"""
        try:
            with open(self.storage_file, 'r', encoding='utf-8') as f:
                data = json.load(f)

            self.chains = {}
            for chain_id, chain_data in data.get("chains", {}).items():
                components = []
                for comp_data in chain_data.get("components", []):
                    # 将protocol字符串转换为Protocol枚举
                    protocol_str = comp_data.get("protocol", "tcp")
                    protocol = Protocol(protocol_str) if protocol_str else Protocol.TCP

                    component = NetworkComponent(
                        id=comp_data["id"],
                        name=comp_data["name"],
                        component_type=comp_data["component_type"],
                        description=comp_data.get("description", ""),
                        inbound_ip=comp_data.get("inbound_ip", ""),
                        inbound_port=comp_data.get("inbound_port"),
                        outbound_ip=comp_data.get("outbound_ip", ""),
                        outbound_port=comp_data.get("outbound_port"),
                        protocol=protocol,
                        tags=comp_data.get("tags", []),
                        created_at=comp_data.get("created_at", "")
                    )
                    components.append(component)

                chain = FirewallLink(
                    id=chain_data["id"],
                    name=chain_data["name"],
                    description=chain_data["description"],
                    purpose=chain_data["purpose"],
                    components=components,
                    created_at=chain_data.get("created_at", ""),
                    updated_at=chain_data.get("updated_at", "")
                )
                self.chains[chain_id] = chain

        except FileNotFoundError:
            print("数据文件不存在，创建新的数据存储")
        except Exception as e:
            print(f"加载数据失败: {e}")


# Web界面实现
from flask import Flask, render_template, request, jsonify, send_file
import io

app = Flask(__name__)
manager = FirewallChainManager()


@app.route('/')
def index():
    """主页面"""
    return render_template('index.html',
                           chains=manager.chains.values(),
                           component_templates=manager.component_templates)


@app.route('/api/chains', methods=['GET'])
def get_chains():
    """获取所有链路"""
    chains_list = []
    for chain in manager.chains.values():
        chain_dict = asdict(chain)
        chain_dict['component_count'] = len(chain.components)
        chains_list.append(chain_dict)

    return jsonify(chains_list)


@app.route('/api/chains', methods=['POST'])
def create_chain():
    """创建新链路"""
    data = request.json
    chain = manager.create_chain(
        name=data['name'],
        description=data.get('description', ''),
        purpose=data.get('purpose', '')
    )
    return jsonify(asdict(chain))


@app.route('/api/chains/<chain_id>', methods=['GET'])
def get_chain(chain_id):
    """获取特定链路"""
    if chain_id not in manager.chains:
        return jsonify({"error": "链路不存在"}), 404

    chain_dict = asdict(manager.chains[chain_id])
    return jsonify(chain_dict)


@app.route('/api/chains/<chain_id>/components', methods=['POST'])
def add_component(chain_id):
    """添加组件到链路"""
    data = request.json

    component = manager.create_component(
        name=data['name'],
        component_type=data['component_type'],
        inbound_ip=data.get('inbound_ip', ''),
        inbound_port=data.get('inbound_port'),
        outbound_ip=data.get('outbound_ip', ''),
        outbound_port=data.get('outbound_port'),
        protocol=Protocol(data.get('protocol', 'tcp')),
        description=data.get('description', ''),
        tags=data.get('tags', [])
    )

    success = manager.add_component_to_chain(chain_id, component)
    if success:
        return jsonify(asdict(component))
    else:
        return jsonify({"error": "添加组件失败"}), 400


@app.route('/api/chains/<chain_id>/mapping', methods=['GET'])
def get_chain_mapping(chain_id):
    """获取链路映射表"""
    df = manager.get_chain_mapping_table(chain_id)
    if df.empty:
        return jsonify({"error": "链路不存在或为空"}), 404

    return jsonify(df.to_dict('records'))


@app.route('/api/chains/<chain_id>/export', methods=['GET'])
def export_chain(chain_id):
    """导出链路到Excel"""
    filename = manager.export_to_excel(chain_id)
    if not filename:
        return jsonify({"error": "导出失败"}), 400

    return send_file(filename, as_attachment=True)


@app.route('/api/chains/export/all', methods=['GET'])
def export_all_chains():
    """导出所有链路到Excel"""
    filename = manager.export_all_chains_to_excel()
    return send_file(filename, as_attachment=True)


@app.route('/api/component-templates', methods=['GET'])
def get_component_templates():
    """获取组件模板"""
    return jsonify(manager.component_templates)


# HTML模板
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>系统防火墙链路管理工具</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css" rel="stylesheet">
    <style>
        .chain-visualization {
            background: #f8f9fa;
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 20px;
            overflow-x: auto;
        }
        .component-node {
            background: white;
            border: 2px solid #007bff;
            border-radius: 8px;
            padding: 15px;
            margin: 10px;
            min-width: 200px;
            text-align: center;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            display: inline-block;
        }
        .component-connector {
            display: inline-block;
            margin: 0 10px;
            color: #6c757d;
            font-size: 20px;
        }
        .mapping-table {
            font-size: 0.9rem;
        }
        .chain-card {
            margin-bottom: 20px;
        }
        .template-badge {
            cursor: pointer;
        }
    </style>
</head>
<body>
    <nav class="navbar navbar-expand-lg navbar-dark bg-dark">
        <div class="container-fluid">
            <a class="navbar-brand" href="#">
                <i class="fas fa-project-diagram"></i> 防火墙链路管理工具
            </a>
        </div>
    </nav>

    <div class="container-fluid mt-4">
        <div class="row">
            <!-- 侧边栏 -->
            <div class="col-md-3">
                <div class="card">
                    <div class="card-header">
                        <h5 class="card-title mb-0">
                            <i class="fas fa-plus"></i> 创建新链路
                        </h5>
                    </div>
                    <div class="card-body">
                        <form id="createChainForm">
                            <div class="mb-3">
                                <label class="form-label">链路名称</label>
                                <input type="text" class="form-control" name="name" required>
                            </div>
                            <div class="mb-3">
                                <label class="form-label">描述</label>
                                <textarea class="form-control" name="description" rows="2"></textarea>
                            </div>
                            <div class="mb-3">
                                <label class="form-label">用途</label>
                                <input type="text" class="form-control" name="purpose" required>
                            </div>
                            <button type="submit" class="btn btn-primary w-100">
                                <i class="fas fa-save"></i> 创建链路
                            </button>
                        </form>
                    </div>
                </div>

                <div class="card mt-4">
                    <div class="card-header">
                        <h5 class="card-title mb-0">
                            <i class="fas fa-cubes"></i> 组件模板
                        </h5>
                    </div>
                    <div class="card-body">
                        {% for key, template in component_templates.items() %}
                        <span class="badge bg-secondary template-badge me-1 mb-1" 
                              data-template="{{ key }}" 
                              data-name="{{ template.name }}">
                            {{ template.name }}
                        </span>
                        {% endfor %}
                    </div>
                </div>
            </div>

            <!-- 主内容区 -->
            <div class="col-md-9">
                <!-- 链路列表 -->
                <div class="card">
                    <div class="card-header d-flex justify-content-between align-items-center">
                        <h5 class="card-title mb-0">
                            <i class="fas fa-list"></i> 防火墙链路列表
                        </h5>
                        <button class="btn btn-success btn-sm" onclick="exportAllChains()">
                            <i class="fas fa-file-excel"></i> 导出所有链路
                        </button>
                    </div>
                    <div class="card-body">
                        <div class="row" id="chainsList">
                            {% for chain in chains %}
                            <div class="col-md-6 chain-card">
                                <div class="card h-100">
                                    <div class="card-body">
                                        <h5 class="card-title">{{ chain.name }}</h5>
                                        <p class="card-text">{{ chain.description }}</p>
                                        <p><strong>用途:</strong> {{ chain.purpose }}</p>
                                        <p><strong>组件数量:</strong> {{ chain.components|length }}</p>
                                        <div class="btn-group w-100">
                                            <button class="btn btn-outline-primary btn-sm" 
                                                    onclick="viewChain('{{ chain.id }}')">
                                                <i class="fas fa-eye"></i> 查看
                                            </button>
                                            <button class="btn btn-outline-success btn-sm" 
                                                    onclick="exportChain('{{ chain.id }}')">
                                                <i class="fas fa-file-excel"></i> 导出
                                            </button>
                                        </div>
                                    </div>
                                </div>
                            </div>
                            {% endfor %}
                        </div>
                    </div>
                </div>

                <!-- 链路详情模态框 -->
                <div class="modal fade" id="chainModal" tabindex="-1">
                    <div class="modal-dialog modal-xl">
                        <div class="modal-content">
                            <div class="modal-header">
                                <h5 class="modal-title" id="chainModalTitle">链路详情</h5>
                                <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                            </div>
                            <div class="modal-body">
                                <div id="chainVisualization" class="chain-visualization"></div>

                                <div class="d-flex justify-content-between align-items-center mb-3">
                                    <h6>映射关系表</h6>
                                    <button class="btn btn-primary btn-sm" onclick="addComponent()">
                                        <i class="fas fa-plus"></i> 添加组件
                                    </button>
                                </div>
                                <div class="table-responsive">
                                    <table class="table table-striped mapping-table" id="mappingTable">
                                        <thead>
                                            <tr>
                                                <th>序号</th>
                                                <th>组件名称</th>
                                                <th>组件类型</th>
                                                <th>源组件</th>
                                                <th>源IP:端口</th>
                                                <th>目标组件</th>
                                                <th>目标IP:端口</th>
                                                <th>协议</th>
                                                <th>描述</th>
                                            </tr>
                                        </thead>
                                        <tbody></tbody>
                                    </table>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- 添加组件模态框 -->
                <div class="modal fade" id="componentModal" tabindex="-1">
                    <div class="modal-dialog">
                        <div class="modal-content">
                            <div class="modal-header">
                                <h5 class="modal-title">添加网络组件</h5>
                                <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                            </div>
                            <div class="modal-body">
                                <form id="componentForm">
                                    <input type="hidden" id="currentChainId">
                                    <div class="mb-3">
                                        <label class="form-label">组件名称</label>
                                        <input type="text" class="form-control" name="name" required>
                                    </div>
                                    <div class="mb-3">
                                        <label class="form-label">组件类型</label>
                                        <select class="form-select" name="component_type" required>
                                            <option value="">选择组件类型</option>
                                            {% for key, template in component_templates.items() %}
                                            <option value="{{ key }}">{{ template.name }}</option>
                                            {% endfor %}
                                            <option value="custom">自定义</option>
                                        </select>
                                    </div>
                                    <div class="row">
                                        <div class="col-md-6">
                                            <div class="mb-3">
                                                <label class="form-label">入向IP</label>
                                                <input type="text" class="form-control" name="inbound_ip">
                                            </div>
                                        </div>
                                        <div class="col-md-6">
                                            <div class="mb-3">
                                                <label class="form-label">入向端口</label>
                                                <input type="number" class="form-control" name="inbound_port">
                                            </div>
                                        </div>
                                    </div>
                                    <div class="row">
                                        <div class="col-md-6">
                                            <div class="mb-3">
                                                <label class="form-label">出向IP</label>
                                                <input type="text" class="form-control" name="outbound_ip">
                                            </div>
                                        </div>
                                        <div class="col-md-6">
                                            <div class="mb-3">
                                                <label class="form-label">出向端口</label>
                                                <input type="number" class="form-control" name="outbound_port">
                                            </div>
                                        </div>
                                    </div>
                                    <div class="mb-3">
                                        <label class="form-label">协议</label>
                                        <select class="form-select" name="protocol">
                                            <option value="tcp">TCP</option>
                                            <option value="udp">UDP</option>
                                            <option value="http">HTTP</option>
                                            <option value="https">HTTPS</option>
                                            <option value="any">Any</option>
                                        </select>
                                    </div>
                                    <div class="mb-3">
                                        <label class="form-label">描述</label>
                                        <textarea class="form-control" name="description" rows="2"></textarea>
                                    </div>
                                </form>
                            </div>
                            <div class="modal-footer">
                                <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">取消</button>
                                <button type="button" class="btn btn-primary" onclick="saveComponent()">保存</button>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/js/bootstrap.bundle.min.js"></script>
    <script>
        let currentChain = null;

        // 创建新链路
        document.getElementById('createChainForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const formData = new FormData(e.target);
            const data = Object.fromEntries(formData);

            try {
                const response = await fetch('/api/chains', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify(data)
                });

                if (response.ok) {
                    location.reload();
                } else {
                    alert('创建失败');
                }
            } catch (error) {
                alert('创建失败: ' + error);
            }
        });

        // 查看链路详情
        async function viewChain(chainId) {
            try {
                const response = await fetch(`/api/chains/${chainId}`);
                if (!response.ok) throw new Error('获取链路失败');

                currentChain = await response.json();
                document.getElementById('chainModalTitle').textContent = currentChain.name;

                // 显示链路可视化
                showChainVisualization(currentChain);

                // 显示映射表
                await showMappingTable(chainId);

                // 设置当前链路ID
                document.getElementById('currentChainId').value = chainId;

                // 显示模态框
                new bootstrap.Modal(document.getElementById('chainModal')).show();
            } catch (error) {
                alert('加载链路失败: ' + error);
            }
        }

        // 显示链路可视化
        function showChainVisualization(chain) {
            const container = document.getElementById('chainVisualization');
            let html = '';

            chain.components.forEach((component, index) => {
                html += `<div class="component-node">
                    <h6>${component.name}</h6>
                    <div class="small text-muted">${component.component_type}</div>
                    <div class="small">入: ${component.inbound_ip || 'N/A'}:${component.inbound_port || 'N/A'}</div>
                    <div class="small">出: ${component.outbound_ip || 'N/A'}:${component.outbound_port || 'N/A'}</div>
                </div>`;

                if (index < chain.components.length - 1) {
                    html += '<div class="component-connector"><i class="fas fa-arrow-right"></i></div>';
                }
            });

            container.innerHTML = html;
        }

        // 显示映射表
        async function showMappingTable(chainId) {
            try {
                const response = await fetch(`/api/chains/${chainId}/mapping`);
                if (!response.ok) throw new Error('获取映射表失败');

                const data = await response.json();
                const tbody = document.querySelector('#mappingTable tbody');
                tbody.innerHTML = '';

                data.forEach((row, index) => {
                    tbody.innerHTML += `
                        <tr>
                            <td>${row.序号}</td>
                            <td>${row.组件名称}</td>
                            <td>${row.组件类型}</td>
                            <td>${row.源组件}</td>
                            <td>${row.源IP}:${row.源端口}</td>
                            <td>${row.目标组件}</td>
                            <td>${row.目标IP}:${row.目标端口}</td>
                            <td>${row.协议}</td>
                            <td>${row.描述}</td>
                        </tr>
                    `;
                });
            } catch (error) {
                alert('加载映射表失败: ' + error);
            }
        }

        // 添加组件
        function addComponent() {
            new bootstrap.Modal(document.getElementById('componentModal')).show();
        }

        // 保存组件
        async function saveComponent() {
            const form = document.getElementById('componentForm');
            const formData = new FormData(form);
            const data = Object.fromEntries(formData);
            const chainId = document.getElementById('currentChainId').value;

            try {
                const response = await fetch(`/api/chains/${chainId}/components`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify(data)
                });

                if (response.ok) {
                    bootstrap.Modal.getInstance(document.getElementById('componentModal')).hide();
                    // 刷新显示
                    await viewChain(chainId);
                } else {
                    alert('添加组件失败');
                }
            } catch (error) {
                alert('添加组件失败: ' + error);
            }
        }

        // 导出单个链路
        function exportChain(chainId) {
            window.open(`/api/chains/${chainId}/export`, '_blank');
        }

        // 导出所有链路
        function exportAllChains() {
            window.open('/api/chains/export/all', '_blank');
        }

        // 模板点击事件
        document.querySelectorAll('.template-badge').forEach(badge => {
            badge.addEventListener('click', () => {
                const template = badge.dataset.template;
                const name = badge.dataset.name;

                document.querySelector('select[name="component_type"]').value = template;
                document.querySelector('input[name="name"]').value = name;
            });
        });
    </script>
</body>
</html>
"""

# 创建模板目录
import os

if not os.path.exists('templates'):
    os.makedirs('templates')

# 保存HTML模板
with open('templates/index.html', 'w', encoding='utf-8') as f:
    f.write(HTML_TEMPLATE)

if __name__ == '__main__':
    print("启动防火墙链路管理工具...")
    print("访问地址: http://127.0.0.1:5000")
    app.run(debug=True, host='0.0.0.0', port=5001)