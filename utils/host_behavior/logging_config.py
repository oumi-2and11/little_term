# 日志配置示例
# 在程序开始时导入并配置

import logging
import sys
from datetime import datetime

def setup_logging(level=logging.INFO, log_file=None):
    """
    配置日志系统
    
    Args:
        level: 日志级别 (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_file: 日志文件路径（可选）
    """
    
    # 日志格式
    log_format = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    date_format = '%Y-%m-%d %H:%M:%S'
    
    # 配置根日志记录器
    handlers = [logging.StreamHandler(sys.stdout)]
    
    # 添加文件处理器
    if log_file:
        handlers.append(logging.FileHandler(log_file, encoding='utf-8'))
    
    logging.basicConfig(
        level=level,
        format=log_format,
        datefmt=date_format,
        handlers=handlers
    )
    
    # 降低某些库的日志级别
    logging.getLogger('urllib3').setLevel(logging.WARNING)
    
    logger = logging.getLogger(__name__)
    logger.info("Logging system initialized")
    
    return logger


# 使用示例
if __name__ == "__main__":
    # 基础配置
    setup_logging(level=logging.INFO)
    
    # 或保存到文件
    # setup_logging(level=logging.DEBUG, log_file='host_behavior.log')
    
    # 测试日志
    logger = logging.getLogger('test')
    logger.debug("This is a debug message")
    logger.info("This is an info message")
    logger.warning("This is a warning message")
    logger.error("This is an error message")
