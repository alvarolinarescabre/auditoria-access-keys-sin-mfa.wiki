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
Description: "Auditoría de creación de Access Keys sin MFA"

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
      Code:
        ZipFile: |
          import boto3
          import logging
          logger = logging.getLogger()
          logger.setLevel(logging.INFO)
          iam = boto3.client('iam')

          def lambda_handler(event, context):
              try:
                  user_name = event['detail']['requestParameters']['userName']
              except KeyError:
                  logger.error(f"⚠️ Evento con estructura inesperada: {event}")
                  return {"status": "SkippedUnexpectedEvent"}

              # Verificar si el usuario tiene MFA
              mfa_devices = iam.list_mfa_devices(UserName=user_name)['MFADevices']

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
      EventPattern:
        source: ['aws.iam']
        detail-type: ['AWS API Call via CloudTrail']
        detail:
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
```
2. Comando de despliegue
Como estás creando recursos de IAM (Roles), debes añadir el flag --capabilities CAPABILITY_NAMED_IAM o AWS rechazará el stack por seguridad.

Ejecuta este comando en tu terminal:

```bash
aws cloudformation deploy \
  --template-file iam-audit-mfa.yaml \
  --stack-name SecOps-IAM-MFA-Auditor \
  --capabilities CAPABILITY_NAMED_IAM \
  --region eu-west-1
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
