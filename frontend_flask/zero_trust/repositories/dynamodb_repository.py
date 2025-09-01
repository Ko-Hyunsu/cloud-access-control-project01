"""
DynamoDB Repository
"""
import json
import logging
from typing import Dict, List, Optional, Any
from datetime import datetime
import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


class DynamoDBRepository:
    """DynamoDB 데이터 저장소"""
    
    def __init__(self, table_name: str = "ZeroTrustSessions"):
        self.table_name = table_name
        self.dynamodb = boto3.resource('dynamodb')
        self.table = self.dynamodb.Table(table_name)
        
    def put_item(self, item: Dict, table_name: str = None) -> bool:
        """아이템 저장"""
        try:
            target_table = self.dynamodb.Table(table_name) if table_name else self.table
            target_table.put_item(Item=item)
            logger.debug(f"Item saved to {target_table.name}")
            return True
        except ClientError as e:
            logger.error(f"Failed to save item: {e}")
            return False
    
    def get_item(self, key: Dict, table_name: str = None) -> Optional[Dict]:
        """아이템 조회"""
        try:
            target_table = self.dynamodb.Table(table_name) if table_name else self.table
            response = target_table.get_item(Key=key)
            return response.get('Item')
        except ClientError as e:
            logger.error(f"Failed to get item: {e}")
            return None
    
    def update_item(self, key: Dict, update_expression: str, 
                   expression_attribute_values: Dict, table_name: str = None) -> bool:
        """아이템 업데이트"""
        try:
            target_table = self.dynamodb.Table(table_name) if table_name else self.table
            target_table.update_item(
                Key=key,
                UpdateExpression=update_expression,
                ExpressionAttributeValues=expression_attribute_values
            )
            logger.debug(f"Item updated in {target_table.name}")
            return True
        except ClientError as e:
            logger.error(f"Failed to update item: {e}")
            return False
    
    def delete_item(self, key: Dict, table_name: str = None) -> bool:
        """아이템 삭제"""
        try:
            target_table = self.dynamodb.Table(table_name) if table_name else self.table
            target_table.delete_item(Key=key)
            logger.debug(f"Item deleted from {target_table.name}")
            return True
        except ClientError as e:
            logger.error(f"Failed to delete item: {e}")
            return False
    
    def query(self, **kwargs) -> List[Dict]:
        """쿼리 실행"""
        try:
            response = self.table.query(**kwargs)
            return response.get('Items', [])
        except ClientError as e:
            logger.error(f"Failed to query: {e}")
            return []
    
    def scan(self, **kwargs) -> List[Dict]:
        """스캔 실행"""
        try:
            response = self.table.scan(**kwargs)
            items = response.get('Items', [])
            
            # 페이지네이션 처리
            while 'LastEvaluatedKey' in response:
                kwargs['ExclusiveStartKey'] = response['LastEvaluatedKey']
                response = self.table.scan(**kwargs)
                items.extend(response.get('Items', []))
            
            return items
        except ClientError as e:
            logger.error(f"Failed to scan: {e}")
            return []
    
    def batch_write(self, items: List[Dict], operation: str = 'put') -> bool:
        """배치 쓰기"""
        try:
            with self.table.batch_writer() as batch:
                for item in items:
                    if operation == 'put':
                        batch.put_item(Item=item)
                    elif operation == 'delete':
                        batch.delete_item(Key=item)
            
            logger.debug(f"Batch {operation} completed for {len(items)} items")
            return True
            
        except ClientError as e:
            logger.error(f"Failed to batch write: {e}")
            return False
    
    def create_table_if_not_exists(self, table_name: str, key_schema: List[Dict], 
                                 attribute_definitions: List[Dict]) -> bool:
        """테이블이 없으면 생성"""
        try:
            table = self.dynamodb.Table(table_name)
            table.load()
            logger.info(f"Table {table_name} already exists")
            return True
        except ClientError as e:
            if e.response['Error']['Code'] == 'ResourceNotFoundException':
                try:
                    self.dynamodb.create_table(
                        TableName=table_name,
                        KeySchema=key_schema,
                        AttributeDefinitions=attribute_definitions,
                        BillingMode='PAY_PER_REQUEST'
                    )
                    logger.info(f"Table {table_name} created successfully")
                    return True
                except ClientError as create_error:
                    logger.error(f"Failed to create table: {create_error}")
                    return False
            else:
                logger.error(f"Error checking table: {e}")
                return False
    
    def get_table_info(self) -> Optional[Dict]:
        """테이블 정보 조회"""
        try:
            response = self.table.meta.client.describe_table(TableName=self.table_name)
            return response['Table']
        except ClientError as e:
            logger.error(f"Failed to get table info: {e}")
            return None
