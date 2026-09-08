# Auditoría de Credenciales y MFA en IAM

## 🎯 Objetivo de la Práctica

Asegurar que ningún usuario IAM tenga privilegios elevados o acceso persistente sin una capa adicional de protección (MFA). Implementaremos un auditor que detecta en tiempo real cuando se crean claves de acceso (Access Keys) sin que el usuario tenga MFA configurado, alertando o bloqueando preventivamente.

## 🏛️ Arquitectura de la Solución

Utilizamos un flujo basado en eventos para "cazar" configuraciones inseguras:

1. **CloudTrail:** Registra cualquier creación de llaves de acceso (`CreateAccessKey`).
2. **EventBridge:** Filtra este evento específico.
3. **AWS Lambda:** El "Auditor" consulta el estado del usuario (¿tiene MFA activo?) y ejecuta una acción (alerta o revocación).

---

# NOTA IMPORTANTE: Desplegar todo en: **us-east-1**

## 🚀 Despliegue de Infraestructura como Código (IaC)

### 1. Plantilla YAML (`iam-audit-mfa.yaml`)

Esta plantilla despliega la Lambda auditora y la regla que la activa.

```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: >
  Auditoría de creación de Access Keys sin MFA.
  IMPORTANTE: IAM es un servicio GLOBAL. CloudTrail entrega sus eventos a
  EventBridge únicamente en la región us-east-1 (N. Virginia), por lo que este
  stack DEBE desplegarse en us-east-1.
  El stack crea su propio Trail de CloudTrail para ser autocontenido. Si la
  cuenta YA tiene un Trail multi-region con eventos de administración, pon el
  parámetro CrearCloudTrail en 'false' para no duplicar costes de entrega.

Parameters:
  CrearCloudTrail:
    Type: String
    AllowedValues: ['true', 'false']
    Default: 'true'
    Description: >
      Crear un Trail de CloudTrail (con su bucket S3). Ponlo en 'false' si la
      cuenta ya tiene un Trail multi-region registrando eventos de administración.

Conditions:
  DesplegarCloudTrail: !Equals [!Ref CrearCloudTrail, 'true']

Resources:
  IAMAuditorRole:
    Type: 'AWS::IAM::Role'
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal: { Service: ['lambda.amazonaws.com'] }
            Action: 'sts:AssumeRole'
      ManagedPolicyArns:
        - 'arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'
      Policies:
        - PolicyName: 'IAMReadOnlyPolicy'
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action: ['iam:ListMFADevices', 'iam:GetUser']
                Resource: '*'

  IAMAuditorFunction:
    Type: 'AWS::Lambda::Function'
    Properties:
      FunctionName: 'SecOps-IAM-MFA-Auditor'
      Runtime: 'python3.12'
      Handler: 'index.lambda_handler'
      Role: !GetAtt IAMAuditorRole.Arn
      Timeout: 15
      Code:
        ZipFile: |
          import boto3
          import logging
          logger = logging.getLogger()
          logger.setLevel(logging.INFO)
          iam = boto3.client('iam')

          def lambda_handler(event, context):
              detail = event.get('detail', {})
              request_parameters = detail.get('requestParameters') or {}
              user_name = request_parameters.get('userName')

              # Si la llamada la hizo el propio usuario sobre sí mismo,
              # CreateAccessKey NO incluye userName en requestParameters:
              # hay que sacarlo de la identidad del llamante.
              if not user_name:
                  user_identity = detail.get('userIdentity') or {}
                  if user_identity.get('type') == 'IAMUser':
                      user_name = user_identity.get('userName')

              if not user_name:
                  logger.error(f"⚠️ Evento con estructura inesperada: {event}")
                  return {"status": "SkippedUnexpectedEvent"}

              try:
                  mfa_devices = iam.list_mfa_devices(UserName=user_name).get('MFADevices', [])
              except Exception as e:
                  logger.error(f"❌ No se pudo consultar MFA para {user_name}: {e}")
                  return {"status": "ErrorCheckingMFA"}

              if not mfa_devices:
                  logger.warning(f"🚨 ALERTA: Usuario {user_name} creó una Access Key SIN MFA.")
                  # Aquí podrías añadir: iam.delete_access_key(...)
              else:
                  logger.info(f"✅ Usuario {user_name} auditado: Tiene MFA.")
              return {"status": "Audited"}

  IAMEventRule:
    Type: 'AWS::Events::Rule'
    Properties:
      Name: 'SecOps-IAM-MFA-Auditor-Rule'
      Description: 'Dispara la auditoría de MFA al crear una Access Key.'
      State: 'ENABLED'
      EventPattern:
        source: ['aws.iam']
        detail-type: ['AWS API Call via CloudTrail']
        detail:
          eventSource: ['iam.amazonaws.com']
          eventName: ['CreateAccessKey']
      Targets:
        - Arn: !GetAtt IAMAuditorFunction.Arn
          Id: 'TriggerAuditor'

  LambdaInvokePermission:
    Type: 'AWS::Lambda::Permission'
    Properties:
      FunctionName: !Ref IAMAuditorFunction
      Action: 'lambda:InvokeFunction'
      Principal: 'events.amazonaws.com'
      SourceArn: !GetAtt IAMEventRule.Arn

  # ==============================================================================
  # CLOUDTRAIL: sin un Trail registrando eventos de administración (Write),
  # EventBridge nunca recibe eventos 'AWS API Call via CloudTrail' y la regla
  # de arriba jamás dispara.
  # ==============================================================================
  CloudTrailBucket:
    Type: 'AWS::S3::Bucket'
    Condition: DesplegarCloudTrail
    DeletionPolicy: Delete
    UpdateReplacePolicy: Delete
    Properties:
      # Sin BucketName: dejamos que CloudFormation genere un nombre único en cada
      # despliegue. Un nombre fijo provoca un 409 'conflicting conditional
      # operation' al reintentar el stack, porque S3 aún está liberando el
      # nombre del bucket borrado en el rollback anterior.
      PublicAccessBlockConfiguration:
        BlockPublicAcls: true
        BlockPublicPolicy: true
        IgnorePublicAcls: true
        RestrictPublicBuckets: true
      BucketEncryption:
        ServerSideEncryptionConfiguration:
          - ServerSideEncryptionByDefault:
              SSEAlgorithm: 'AES256'
      LifecycleConfiguration:
        Rules:
          # Práctica de laboratorio: purgamos los logs a los 7 días.
          - Id: 'ExpirarLogsDeLaboratorio'
            Status: 'Enabled'
            ExpirationInDays: 7

  CloudTrailBucketPolicy:
    Type: 'AWS::S3::BucketPolicy'
    Condition: DesplegarCloudTrail
    Properties:
      Bucket: !Ref CloudTrailBucket
      PolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Sid: 'AWSCloudTrailAclCheck'
            Effect: Allow
            Principal:
              Service: 'cloudtrail.amazonaws.com'
            Action: 's3:GetBucketAcl'
            Resource: !GetAtt CloudTrailBucket.Arn
            Condition:
              StringEquals:
                'aws:SourceArn': !Sub 'arn:aws:cloudtrail:${AWS::Region}:${AWS::AccountId}:trail/SecOps-Audit-Trail-Chamo'
          - Sid: 'AWSCloudTrailWrite'
            Effect: Allow
            Principal:
              Service: 'cloudtrail.amazonaws.com'
            Action: 's3:PutObject'
            Resource: !Sub '${CloudTrailBucket.Arn}/AWSLogs/${AWS::AccountId}/*'
            Condition:
              StringEquals:
                's3:x-amz-acl': 'bucket-owner-full-control'
                'aws:SourceArn': !Sub 'arn:aws:cloudtrail:${AWS::Region}:${AWS::AccountId}:trail/SecOps-Audit-Trail-Chamo'

  SecOpsTrail:
    Type: 'AWS::CloudTrail::Trail'
    Condition: DesplegarCloudTrail
    # El Trail falla si el bucket todavía no tiene la política que lo autoriza.
    DependsOn: CloudTrailBucketPolicy
    Properties:
      TrailName: 'SecOps-Audit-Trail'
      S3BucketName: !Ref CloudTrailBucket
      IsLogging: true
      # Ambos son imprescindibles para capturar eventos de IAM (servicio global).
      IsMultiRegionTrail: true
      IncludeGlobalServiceEvents: true
      EnableLogFileValidation: true

Outputs:
  NombreFuncion:
    Description: 'Función Lambda que audita el MFA'
    Value: !Ref IAMAuditorFunction
  GrupoDeLogs:
    Description: 'CloudWatch Log Group donde ver el resultado de la auditoría'
    Value: !Sub '/aws/lambda/${IAMAuditorFunction}'
  BucketDeTrail:
    Description: 'Bucket con los logs de CloudTrail (vacíalo antes de borrar el stack)'
    Condition: DesplegarCloudTrail
    Value: !Ref CloudTrailBucket
```
2. Comando de despliegue
Como estás creando recursos de IAM (Roles), debes añadir el flag --capabilities CAPABILITY_NAMED_IAM o AWS rechazará el stack por seguridad.

Ejecuta este comando en tu terminal:

```bash
aws cloudformation deploy \
  --template-file iam-audit-mfa.yaml \
  --stack-name SecOps-IAM-MFA-Auditor \
  --capabilities CAPABILITY_NAMED_IAM \
  --region us-east-1
```
---

## 🧪 Pruebas y Validación (Chaos Engineering)

Para verificar que tu auditor funciona:

1. **Crea un usuario de prueba:** Ve a la consola de IAM y crea un usuario (ej. `test-user`). **No** le asignes MFA.
2. **Crea Access Keys:** Dentro de las credenciales del usuario, pulsa "Create access key".
3. **Observa la auditoría:**
* Ve a **CloudWatch -> Log Groups** y abre `/aws/lambda/SecOps-IAM-MFA-Auditor`.
* Verás el log de alerta: `🚨 ALERTA: Usuario test-user creó una Access Key SIN MFA.`
---
